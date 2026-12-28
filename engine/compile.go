package engine

import (
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"github.com/naveenchander30/thyreos/internal/operator"
	"github.com/naveenchander30/thyreos/internal/transform"
	"github.com/naveenchander30/thyreos/seclang"
)

// compiled is a rule set in the form the evaluator runs. It never changes after New.
type compiled struct {
	phases [6][]*rule // index 1 to 5
	rules  []*rule    // every starter rule, by its number
	byID   map[int]*rule
	slots  *slotNames

	transforms []transform.Func
	checks     []check

	words     int      // words in a set of checks
	always    []uint64 // checks no literal is known for
	literals  literalIndex
	byteNeeds []byteNeed

	settings settings
}

// settings are the directives that are not rules.
type settings struct {
	engineOff, detectionOnly bool
	requestBodyOff           bool
	responseBodyOff          bool
	maxArgs, maxFiles        int
	maxJSONDepth             int
	maxRespBody              int
	respTypes                []string
}

type check struct {
	op  operator.Operator
	key string
}

// rule is one link of a chain.
type rule struct {
	num    int // among starter rules, for removal
	id     int
	phase  int
	pos    int // position in the rule set, for skipAfter
	always bool
	paran  int
	src    *seclang.Rule

	targets    []target
	pipeline   int // number of the transformation pipeline, for the view cache
	transforms []int
	multi      bool
	capture    bool

	check  int // number of a shared check, or -1
	op     operator.Operator
	negate bool
	arg    macro
	num1   numericOp // set for eq, ge, gt, le, lt

	msg    macro
	data   macro // logdata
	sets   []setVar
	ctls   []ctl
	skipTo int // index in its phase to go on at after a match, or -1
	next   *rule
}

type numericOp uint8

const (
	notNumeric numericOp = iota
	opEq
	opGe
	opGt
	opLe
	opLt
)

var numericOps = map[string]numericOp{"eq": opEq, "ge": opGe, "gt": opGt, "le": opLe, "lt": opLt}

type setVar struct {
	slot    int // or -1 for a computed name
	key     macro
	op      seclang.SetVarOp
	value   macro
	isScore bool // adds to a per-level anomaly score
}

type ctlKind uint8

const (
	ctlRemoveRules ctlKind = iota
	ctlRemoveTarget
	ctlBodyProcessor
	ctlForceBody
	ctlEngine
	ctlNone
)

type ctl struct {
	kind  ctlKind
	value string
	rules []int // numbers of the rules concerned
	coll  string
	sel   selector
}

type compiler struct {
	*compiled
	files       fs.FS
	transformID map[string]int
	pipelineID  map[string]int
	checkID     map[string]int
	markers     map[string][]int
	pending     []pendingCtl
}

type pendingCtl struct {
	r   *rule
	src seclang.Ctl
}

func compile(f *seclang.File, files fs.FS) (*compiled, error) {
	c := &compiler{
		compiled:    &compiled{byID: map[int]*rule{}, slots: newSlotNames()},
		files:       files,
		transformID: map[string]int{},
		pipelineID:  map[string]int{},
		checkID:     map[string]int{},
		markers:     map[string][]int{},
	}
	removed := map[*seclang.Rule]bool{}
	for pos, it := range f.Items {
		switch it := it.(type) {
		case *seclang.Marker:
			c.markers[it.Name] = append(c.markers[it.Name], pos)
		case *seclang.UpdateTarget:
			for _, prev := range f.Items[:pos] {
				if r, ok := prev.(*seclang.Rule); ok && matches(r, it.By, it.Match) {
					r.Variables = append(r.Variables[:len(r.Variables):len(r.Variables)], it.Variables...)
				}
			}
		case *seclang.Directive:
			if by, ok := removeDirectives[strings.ToLower(it.Name)]; ok {
				for _, prev := range f.Items[:pos] {
					if r, ok := prev.(*seclang.Rule); ok {
						for _, arg := range it.Args {
							for _, one := range strings.Fields(arg) {
								if by != "id" {
									one = arg
								}
								if matches(r, by, one) {
									removed[r] = true
								}
							}
						}
					}
				}
				continue
			}
			if err := c.directive(it); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", it.File, it.Line, err)
			}
		}
	}
	for pos, it := range f.Items {
		r, ok := it.(*seclang.Rule)
		if !ok || removed[r] {
			continue
		}
		cr, err := c.rule(r, pos, r.Phase)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: rule %d: %w", r.File, r.Line, r.ID, err)
		}
		for link := cr; link != nil; link = link.next {
			link.num = len(c.rules)
		}
		c.rules = append(c.rules, cr)
		c.byID[cr.id] = cr
		c.phases[cr.phase] = append(c.phases[cr.phase], cr)
	}
	if err := c.resolveSkips(); err != nil {
		return nil, err
	}
	if err := c.resolveCtls(); err != nil {
		return nil, err
	}
	return c.compiled, c.buildPrefilter()
}

var removeDirectives = map[string]string{
	"secruleremovebyid": "id", "secruleremovebytag": "tag", "secruleremovebymsg": "msg",
}

// matches reports whether a rule is meant by an id, an id range, a tag or a message.
func matches(r *seclang.Rule, by, what string) bool {
	what = strings.Trim(what, `"'`)
	switch by {
	case "tag":
		for _, t := range r.Tags {
			if t == what {
				return true
			}
		}
		return false
	case "msg":
		return r.Msg == what
	}
	lo, hi, isRange := strings.Cut(what, "-")
	a, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return false
	}
	b := a
	if isRange {
		if b, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return false
		}
	}
	return r.ID >= a && r.ID <= b
}

func (c *compiler) directive(d *seclang.Directive) error {
	arg := ""
	if len(d.Args) > 0 {
		arg = d.Args[0]
	}
	number := func(dst *int) error {
		n, err := strconv.Atoi(arg)
		if err != nil || n < 0 {
			return fmt.Errorf("%s: %q is not a number", d.Name, arg)
		}
		*dst = n
		return nil
	}
	s := &c.settings
	switch strings.ToLower(d.Name) {
	case "secruleengine":
		s.engineOff = strings.EqualFold(arg, "Off")
		s.detectionOnly = strings.EqualFold(arg, "DetectionOnly")
	case "secrequestbodyaccess":
		s.requestBodyOff = strings.EqualFold(arg, "Off")
	case "secresponsebodyaccess":
		s.responseBodyOff = strings.EqualFold(arg, "Off")
	case "secargumentslimit":
		return number(&s.maxArgs)
	case "secuploadfilelimit":
		return number(&s.maxFiles)
	case "secrequestbodyjsondepthlimit":
		return number(&s.maxJSONDepth)
	case "secresponsebodylimit":
		return number(&s.maxRespBody)
	case "secresponsebodymimetype":
		s.respTypes = nil
		for _, a := range d.Args {
			s.respTypes = append(s.respTypes, strings.Fields(a)...)
		}
	}
	// The rest concerns audit logs, storage and buffering, which the service decides.
	return nil
}

func (c *compiler) rule(src *seclang.Rule, pos, phase int) (*rule, error) {
	if phase < 1 || phase > 5 {
		return nil, fmt.Errorf("phase %d does not exist", phase)
	}
	r := &rule{id: src.ID, phase: phase, pos: pos, always: src.Unconditional, src: src,
		multi: src.MultiMatch, capture: src.Capture, check: -1, skipTo: -1}
	for _, t := range src.Tags {
		if n, ok := strings.CutPrefix(t, "paranoia-level/"); ok {
			r.paran, _ = strconv.Atoi(n)
		}
	}
	var err error
	if r.targets, err = c.compileTargets(src.Variables); err != nil {
		return nil, err
	}
	if !r.always && len(r.targets) == 0 {
		return nil, fmt.Errorf("no variable to look at")
	}
	for _, name := range src.Transforms {
		id, ok := c.transformID[name]
		if !ok {
			f, known := transform.Lookup(name)
			if !known {
				return nil, fmt.Errorf("transformation %s is not supported", name)
			}
			id = len(c.transforms)
			c.transformID[name] = id
			c.transforms = append(c.transforms, f)
		}
		r.transforms = append(r.transforms, id)
	}
	key := strings.Join(src.Transforms, ",")
	if _, ok := c.pipelineID[key]; !ok {
		c.pipelineID[key] = len(c.pipelineID)
	}
	r.pipeline = c.pipelineID[key]

	if !r.always {
		if err := c.operator(r, src.Operator); err != nil {
			return nil, err
		}
	}
	if r.data, err = c.macro(src.LogData); err != nil {
		return nil, err
	}
	if r.msg, err = c.macro(src.Msg); err != nil {
		return nil, err
	}
	for _, sv := range src.SetVars {
		if sv.Collection != "TX" {
			return nil, fmt.Errorf("setvar on %s is not supported", sv.Collection)
		}
		out := setVar{slot: -1, op: sv.Op}
		if strings.Contains(sv.Key, "%{") {
			if out.key, err = c.macro(sv.Key); err != nil {
				return nil, err
			}
		} else {
			out.slot = c.slots.of(sv.Key)
			out.isScore = sv.Op == seclang.Add &&
				(strings.HasPrefix(sv.Key, "inbound_anomaly_score_pl") || strings.HasPrefix(sv.Key, "outbound_anomaly_score_pl"))
		}
		if out.value, err = c.macro(sv.Value); err != nil {
			return nil, err
		}
		r.sets = append(r.sets, out)
	}
	for _, x := range src.Ctls {
		c.pending = append(c.pending, pendingCtl{r, x})
	}
	if src.Chain != nil {
		if r.next, err = c.rule(src.Chain, pos, phase); err != nil {
			return nil, err
		}
		for link := r.next; link != nil; link = link.next {
			link.id = src.ID
		}
	}
	return r, nil
}

func (c *compiler) operator(r *rule, o seclang.Operator) error {
	r.negate = o.Negate
	var err error
	if r.arg, err = c.macro(o.Arg); err != nil {
		if o.Name != "rx" && o.Name != "pm" {
			return err
		}
		r.arg = macro{static: true, text: o.Arg} // "%{" is ordinary text in a pattern
	}
	if n, ok := numericOps[o.Name]; ok {
		r.num1 = n
		return nil
	}
	key, files := o.Name+" "+o.Arg, c.files
	if o.Negate {
		key = "!" + key // a negated operator may judge differently, see operator.Negatable
	}
	if dir := path.Dir(r.src.File); files != nil && dir != "." && strings.HasSuffix(strings.ToLower(o.Name), "fromfile") {
		// Data files are named relative to the rule file.
		if files, err = fs.Sub(files, dir); err != nil {
			return err
		}
		key += " " + dir
	}
	if id, ok := c.checkID[key]; ok {
		r.op, r.check = c.checks[id].op, id
		return nil
	}
	if r.op, err = operator.New(o.Name, o.Arg, files); err != nil {
		return err
	}
	if n, ok := r.op.(operator.Negatable); ok && o.Negate {
		r.op = n.Negated()
	}
	if r.arg.static {
		r.check = len(c.checks)
		c.checkID[key] = r.check
		c.checks = append(c.checks, check{r.op, key})
	}
	return nil
}

// resolveSkips turns skipAfter into the place in the same phase where evaluation goes on.
// A marker that does not follow the rule would silently skip the rest of the phase, which is
// never what the author wants, so it is an error.
func (c *compiler) resolveSkips() error {
	for _, list := range c.phases {
		for _, r := range list {
			if r.src.SkipAfter == "" {
				continue
			}
			r.skipTo = len(list)
			found := false
			for _, m := range c.markers[r.src.SkipAfter] {
				if m > r.pos {
					found = true
					for i, later := range list {
						if later.pos > m {
							r.skipTo = i
							break
						}
					}
					break
				}
			}
			if !found {
				return fmt.Errorf("rule %d: no SecMarker %q follows it", r.id, r.src.SkipAfter)
			}
		}
	}
	return nil
}

func (c *compiler) resolveCtls() error {
	for _, p := range c.pending {
		out := ctl{value: p.src.Value}
		name := strings.ToLower(p.src.Name)
		by, target := "", false
		switch name {
		case "ruleremovebyid":
			by = "id"
		case "ruleremovebytag":
			by = "tag"
		case "ruleremovebymsg":
			by = "msg"
		case "ruleremovetargetbyid":
			by, target = "id", true
		case "ruleremovetargetbytag":
			by, target = "tag", true
		case "ruleremovetargetbymsg":
			by, target = "msg", true
		case "requestbodyprocessor":
			out.kind, out.value = ctlBodyProcessor, strings.ToUpper(p.src.Value)
		case "forcerequestbodyvariable":
			out.kind = ctlForceBody
		case "ruleengine":
			out.kind = ctlEngine
		case "auditengine", "auditlogparts", "debugloglevel":
			out.kind = ctlNone
		default:
			return fmt.Errorf("rule %d: ctl:%s is not supported", p.r.id, p.src.Name)
		}
		if by != "" {
			for _, r := range c.rules {
				if matches(r.src, by, p.src.Value) {
					out.rules = append(out.rules, r.num)
				}
			}
			out.kind = ctlRemoveRules
		}
		if target {
			out.kind = ctlRemoveTarget
			coll, sel, _ := strings.Cut(p.src.Target, ":")
			out.coll = strings.ToUpper(coll)
			v := seclang.Variable{Collection: out.coll, Selector: sel}
			if len(sel) > 2 && sel[0] == '/' && sel[len(sel)-1] == '/' {
				v.Regex, v.Selector = true, sel[1:len(sel)-1]
			}
			var err error
			if out.sel, err = compileSelector(v); err != nil {
				return fmt.Errorf("rule %d: %w", p.r.id, err)
			}
		}
		if out.kind != ctlNone {
			p.r.ctls = append(p.r.ctls, out)
		}
	}
	return nil
}

func (c *compiler) buildPrefilter() error {
	c.words = (len(c.checks) + 63) / 64
	c.always = make([]uint64, c.words)
	ids := map[string]int{}
	var lits []string
	for i, ch := range c.checks {
		var any []string
		ok := false
		if p, is := ch.op.(operator.Prefilterable); is {
			any, ok = p.Literals()
		}
		if !ok {
			c.always[i>>6] |= 1 << (i & 63)
		}
		for _, l := range any {
			id, seen := ids[l]
			if !seen {
				id = len(lits)
				ids[l] = id
				lits = append(lits, l)
				c.literals.needed = append(c.literals.needed, make([]uint64, c.words))
			}
			c.literals.needed[id][i>>6] |= 1 << (i & 63)
		}
		if expr, is := strings.CutPrefix(ch.key, "rx "); is {
			if n, sets, ok := regexNeeds(rxFlags + expr); ok {
				c.byteNeeds = append(c.byteNeeds, byteNeed{check: i, minLen: n, sets: sets})
			}
		}
	}
	c.literals.words = (len(lits) + 63) / 64
	if len(lits) > 0 {
		c.literals.set = operator.NewLiteralSet(lits)
	}
	return nil
}

// rxFlags are the flags @rx compiles with; see package operator.
const rxFlags = "(?sm)"
