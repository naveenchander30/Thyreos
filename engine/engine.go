package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/seclang"
)

// Config says what to enforce and how.
type Config struct {
	Rules string // SecLang text, usually from CRS
	Files fs.FS  // what Include and @pmFromFile read
	Mode  Mode   // default Block

	// WorkLimit bounds the work spent on one request (see Work); 0 means no limit.
	WorkLimit int64
	// AllowOverLimit lets a request through that exceeds WorkLimit. By default it is
	// blocked: the part that was not inspected could hold anything.
	AllowOverLimit bool

	// Inspect are additional checks, run once the body is parsed and before the rules look
	// at it. They may change the parsed fields.
	Inspect []func(*Request, *fields.Parsed) []Finding

	// Observe, if set, is called for every request after its verdict.
	Observe func(*Request, *fields.Parsed, Decision)
}

// DefaultWorkLimit is a sensible WorkLimit: 0.2 to 0.6 s of CPU time on a 2020s laptop. An
// ordinary text body of 1 MB stays below it.
const DefaultWorkLimit = 50_000_000

// Finding is the result of an additional check.
type Finding struct {
	RuleID  int
	Message string
	Field   string
	Score   int // added to the request's anomaly score; 0 only reports
}

// Engine runs one compiled rule set. It implements Inspector.
type Engine struct {
	*compiled
	mode    Mode
	cfg     Config
	limits  fields.Limits
	pool    sync.Pool
	inScore int // slots
	inLimit int
	outScore,
	outLimit int
	inPL1 int
}

// New parses and compiles the rules.
func New(cfg Config) (*Engine, error) {
	switch cfg.Mode {
	case "":
		cfg.Mode = Block
	case Block, Detect, Off:
	default:
		return nil, fmt.Errorf("unknown mode %q", cfg.Mode)
	}
	f, err := seclang.Parse(cfg.Files, "rules", cfg.Rules)
	if err != nil {
		return nil, err
	}
	c, err := compile(f, cfg.Files)
	if err != nil {
		return nil, err
	}
	e := &Engine{compiled: c, mode: cfg.Mode, cfg: cfg}
	e.inScore = c.slots.of("blocking_inbound_anomaly_score")
	e.inLimit = c.slots.of("inbound_anomaly_score_threshold")
	e.outScore = c.slots.of("blocking_outbound_anomaly_score")
	e.outLimit = c.slots.of("outbound_anomaly_score_threshold")
	e.inPL1 = c.slots.of("inbound_anomaly_score_pl1")
	e.limits = fields.Limits{MaxArgs: c.settings.maxArgs, MaxFiles: c.settings.maxFiles,
		MaxJSONDepth: c.settings.maxJSONDepth, MaxRespBody: c.settings.maxRespBody}
	e.pool.New = func() any {
		pipelines := 0
		for _, r := range c.rules {
			for ; r != nil; r = r.next {
				pipelines = max(pipelines, r.pipeline+1)
			}
		}
		return &transaction{e: e, c: c,
			slots: make([]txVar, len(c.slots.names)),
			views: make([]view, pipelines*int(lastStatic))}
	}
	return e, nil
}

// RuleCount is the number of rules, a chain counting as one.
func (e *Engine) RuleCount() int { return len(e.rules) }

type interruption struct {
	rule, status int
	reason       string
}

// transaction is the state of one request. It is reused through a pool.
type transaction struct {
	e *Engine
	c *compiled

	parsed *fields.Parsed
	tab    table
	items  [lastStatic][]item
	stamps [lastStatic]uint32
	views  []view
	stamp  uint32

	slots      []txVar
	extra      map[string]*txVar
	extraNames []string

	matchedVar, matchedVarName string
	matchedOrigin              fields.Origin
	matched                    []matchedValue
	scoreAdded                 int

	removed        []uint64
	removedTargets []removedTarget

	phase         int
	forceBody     bool
	engineOff     bool
	detectionOnly bool
	interrupted   bool
	allowed       bool
	wouldBlock    *interruption

	matches []Match
	work    Work
	closed  bool
}

func (e *Engine) get() *transaction {
	tx := e.pool.Get().(*transaction)
	tx.tab.reset(e.compiled)
	for k := range tx.items {
		clear(tx.items[k])
		tx.items[k] = tx.items[k][:0]
	}
	tx.stamp++
	if tx.stamp > 1<<30 { // long before the stamps could wrap around
		tx.stamp = 1
		clear(tx.views)
	}
	for k := range tx.stamps {
		tx.stamps[k] = tx.stamp
	}
	clear(tx.slots)
	tx.extra, tx.extraNames = nil, nil
	tx.parsed = nil
	tx.matchedVar, tx.matchedVarName, tx.matchedOrigin = "", "", fields.FromUnknown
	clear(tx.matched[:cap(tx.matched)])
	tx.matched = tx.matched[:0]
	tx.removed, tx.removedTargets = nil, nil
	tx.phase, tx.scoreAdded = 0, 0
	tx.forceBody, tx.interrupted, tx.allowed, tx.closed = false, false, false, false
	tx.engineOff = e.settings.engineOff || e.mode == Off
	tx.detectionOnly = e.settings.detectionOnly || e.mode == Detect
	tx.wouldBlock, tx.matches = nil, nil
	tx.work = Work{Limit: e.cfg.WorkLimit}
	return tx
}

// Begin runs the request phases.
func (e *Engine) Begin(req *Request) (Transaction, Decision) {
	tx := e.get()
	p := fields.ParseHead(req, e.limits)
	tx.parsed = p
	tx.loadHead(req, p)

	tx.phase = 1
	tx.runPhase(1)
	if !tx.stopped(1) {
		tx.phase = 2
		if len(req.Body) > 0 && !e.settings.requestBodyOff {
			fields.ParseBody(p, req, e.limits, tx.forceBody)
			tx.spend(len(req.Body))
			if req.BodyTruncated {
				// Of course a body that was cut does not parse to its end.
				p.BodyError, p.MultipartStrict = "", ""
			}
		}
		for _, inspect := range e.cfg.Inspect {
			for _, f := range inspect(req, p) {
				tx.finding(f)
			}
		}
		tx.loadBody(p)
		tx.runPhase(2)
	}
	d := tx.decide(e.inScore, e.inLimit)
	if e.cfg.Observe != nil {
		e.cfg.Observe(req, p, d)
	}
	return tx, d
}

func (tx *transaction) finding(f Finding) {
	if f.Score > 0 {
		v := &tx.slots[tx.e.inPL1]
		*v = numVar(v.Int() + f.Score)
	}
	if len(tx.matches) < maxReported {
		tx.matches = append(tx.matches, Match{RuleID: f.RuleID, Message: f.Message, Field: f.Field, ParanoiaLevel: 1, ScoreAdded: f.Score})
	}
}

// InspectResponse runs the response phases.
func (tx *transaction) InspectResponse(resp *Response) Decision {
	tx.matches, tx.wouldBlock, tx.interrupted = nil, nil, false
	if tx.engineOff || tx.allowed {
		return Decision{Action: ActionAllow, Work: tx.work}
	}
	tx.work = Work{Limit: tx.work.Limit}
	p := tx.parsed
	r := *resp
	if tx.e.settings.responseBodyOff {
		r.Body = nil
	}
	fields.ParseResponse(p, &r, tx.e.limits, tx.e.settings.respTypes)
	tx.load(kRespHeaders, p.RespHeaders)
	tx.single(kRespProtocol, p.RespProtocol)
	tx.single(kRespStatus, strconv.Itoa(p.Status))
	tx.phase = 3
	tx.runPhase(3)
	if !tx.stopped(3) {
		tx.phase = 4
		tx.single(kRespBody, p.RespBody)
		tx.runPhase(4)
	}
	return tx.decide(tx.e.outScore, tx.e.outLimit)
}

// Finish runs the logging phase and returns what it reports. The service does not need it:
// decisions already hold the scores that phase summarises.
func (tx *transaction) Finish() []Match {
	tx.matches = nil
	tx.work.Exceeded, tx.work.Limit = false, 0
	tx.phase = 5
	tx.runPhase(5)
	return tx.matches
}

// Finisher is implemented by this engine's transactions; see Finish.
type Finisher interface{ Finish() []Match }

func (tx *transaction) Close() {
	if !tx.closed {
		tx.closed = true
		tx.e.pool.Put(tx)
	}
}

func (tx *transaction) decide(score, limit int) Decision {
	d := Decision{Action: ActionAllow, Matches: tx.matches, Work: tx.work,
		Score: tx.slots[score].Int(), Threshold: tx.slots[limit].Int()}
	if w := tx.wouldBlock; w != nil {
		d.RuleID, d.Reason = w.rule, w.reason
		if tx.interrupted {
			d.Action, d.Status = ActionBlock, w.status
		}
	}
	if tx.work.Exceeded && d.Action == ActionAllow {
		d.Reason = "inspection exceeded its work limit"
		if !tx.e.cfg.AllowOverLimit && !tx.detectionOnly {
			d.Action, d.Status = ActionBlock, 413
		}
	}
	return d
}

func (tx *transaction) load(k kind, fs []fields.Field) {
	tx.items[k] = tx.items[k][:0]
	for i := range fs {
		tx.items[k] = append(tx.items[k], item{name: fs[i].Name, key: strings.ToLower(fs[i].Name),
			str: tx.tab.add(fs[i].Value), origin: fs[i].Origin, alias: strings.ToLower(phpAlias(&fs[i]))})
	}
	tx.touch(k)
}

func (tx *transaction) loadNames(k kind, fs []fields.Field) {
	tx.items[k] = tx.items[k][:0]
	for i := range fs {
		it := item{name: fs[i].Name, key: strings.ToLower(fs[i].Name), str: tx.tab.add(fs[i].Name), origin: fs[i].Origin}
		tx.items[k] = append(tx.items[k], it)
		if a := phpAlias(&fs[i]); a != "" {
			it.name, it.key, it.str, it.extra = a, strings.ToLower(a), tx.tab.add(a), true
			tx.items[k] = append(tx.items[k], it)
		}
	}
	tx.touch(k)
}

// phpAlias returns the name PHP gives a parameter ("a.b" becomes "a_b") if it is another
// one. As in Coraza, rules see both, so that a payload cannot hide in the difference.
func phpAlias(f *fields.Field) string {
	switch f.Origin {
	case fields.FromQuery, fields.FromForm, fields.FromMultipart:
		if a := fields.PHPName(f.Name); a != f.Name {
			return a
		}
	}
	return ""
}

func (tx *transaction) single(k kind, v string) {
	tx.items[k] = append(tx.items[k][:0], item{str: tx.tab.add(v)})
	tx.touch(k)
}

// touch invalidates the views of a kind.
func (tx *transaction) touch(k kind) {
	tx.stamp++
	tx.stamps[k] = tx.stamp
}

func (tx *transaction) loadHead(req *Request, p *fields.Parsed) {
	tx.load(kHeaders, p.Headers)
	if hs := tx.items[kHeaders]; len(hs) == len(req.Headers) {
		for i := range hs { // report names as the client wrote them
			if strings.EqualFold(hs[i].name, req.Headers[i].Name) {
				hs[i].name = req.Headers[i].Name
			}
		}
	}
	tx.load(kHeadersJoined, joinRepeated(p.Headers))
	tx.loadNames(kHeaderNames, p.Headers)
	tx.load(kCookies, p.Cookies)
	tx.loadNames(kCookieNames, p.Cookies)
	tx.load(kArgsGet, p.ArgsGet)
	tx.loadNames(kArgsGetNames, p.ArgsGet)
	tx.single(kMethod, p.Method)
	tx.single(kProtocol, p.Protocol)
	tx.single(kRequestLine, p.RequestLine)
	tx.single(kURIRaw, p.URIRaw)
	tx.single(kURI, p.URI)
	tx.single(kFilename, p.Filename)
	tx.single(kBasename, p.Basename)
	tx.single(kQueryString, p.QueryString)
	tx.single(kRemoteAddr, p.RemoteAddr)
	tx.single(kRequestBody, "")
	tx.single(kRespBody, "")
	var id [16]byte
	_, _ = rand.Read(id[:])
	tx.single(kUniqueID, hex.EncodeToString(id[:]))
}

func (tx *transaction) loadBody(p *fields.Parsed) {
	tx.load(kArgsGet, p.ArgsGet)
	tx.loadNames(kArgsGetNames, p.ArgsGet)
	tx.load(kArgsPost, p.ArgsPost)
	tx.loadNames(kArgsPostNames, p.ArgsPost)
	tx.load(kFiles, p.Files)
	tx.loadNames(kFileNames, p.Files)
	tx.load(kPartHeaders, p.PartHeads)
	tx.load(kXMLText, p.XMLText)
	tx.load(kXMLAttrs, p.XMLAttrs)
	tx.load(kFilenameCharset, p.FilenameCharset)
	tx.single(kRequestBody, p.Body)
}

// joinRepeated returns, for every header sent more than once, its values joined with a
// comma: that is how a backend may read them.
func joinRepeated(hs []fields.Field) []fields.Field {
	var out []fields.Field
	for i, h := range hs {
		first := true
		for _, prev := range hs[:min(i, maxJoinScan)] {
			if prev.Name == h.Name {
				first = false
				break
			}
		}
		if !first || i >= maxJoinScan {
			continue
		}
		var all []string
		for _, later := range hs[i:] {
			if later.Name == h.Name {
				all = append(all, later.Value)
			}
		}
		if len(all) > 1 {
			out = append(out, fields.Field{Name: h.Name, Value: strings.Join(all, ", "), Origin: fields.FromHeader})
		}
	}
	return out
}

// maxJoinScan bounds the quadratic search above; servers accept far fewer headers.
const maxJoinScan = 256
