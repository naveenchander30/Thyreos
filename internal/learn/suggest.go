package learn

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/naveenchander30/thyreos/internal/fields"
)

// Kind is what a suggested rule checks.
type Kind string

const (
	KindPattern Kind = "pattern" // the value has the learned type or is one of an enumeration
	KindChars   Kind = "chars"   // free text without characters that were never normal
	KindLength  Kind = "length"  // the value is not longer than normal
)

// Suggestion is a rule for a person to judge. Nothing applies it.
type Suggestion struct {
	ID       int       `json:"id"` // rule id; the same suggestion keeps it
	Method   string    `json:"method"`
	Path     string    `json:"path"` // template such as /users/{id}
	Param    string    `json:"param"`
	In       string    `json:"in"`     // "query" or "body"
	Origin   string    `json:"origin"` // query, form, multipart, json or graphql
	Kind     Kind      `json:"kind"`
	Type     Type      `json:"type"`
	Summary  string    `json:"summary"`
	Rule     string    `json:"rule"` // ModSecurity rule text
	Evidence Evidence  `json:"evidence"`
	Effect   Effect    `json:"effect"`
	Outliers []Outlier `json:"outliers,omitempty"`
}

// Evidence is what a suggestion rests on. Client counts are estimates.
type Evidence struct {
	Samples  int       `json:"samples"` // requests to the endpoint that were learned from
	Clients  int       `json:"clients"` // that sent the parameter; the estimate ends near 260
	Values   int       `json:"values"`  // values of the parameter
	First    time.Time `json:"first"`   // period in which the parameter was seen
	Last     time.Time `json:"last"`
	Presence float64   `json:"presence"` // share of requests that had the parameter
	Coverage float64   `json:"coverage"` // share of the values that the rule accepts, at least
}

// Effect is what the rule would have done to the traffic it was learned from.
type Effect struct {
	Flagged int    `json:"flagged"` // values the rule would have scored, at most
	Values  int    `json:"values"`
	Text    string `json:"text"`
}

// maxExcept bounds the templates excluded from one rule.
const maxExcept = 64

// profile is a private copy of one endpoint.
type profile struct {
	method int
	segs   []segment
	ep     *endpoint
}

func (e *endpoint) clone() *endpoint {
	c := &endpoint{samples: e.samples, clients: e.clients, first: e.first, last: e.last,
		params: make(map[paramKey]*param, len(e.params))}
	for k, p := range e.params {
		q := *p
		q.enum.entries = slices.Clone(p.enum.entries)
		c.params[k] = &q
	}
	return c
}

// snapshot copies the endpoints that keep selects, and lists the templates of all.
func (l *Learner) snapshot(keep func(*endpoint) bool) (ps []profile, all [][][]segment) {
	all = make([][][]segment, len(methods))
	l.mu.RLock()
	defer l.mu.RUnlock()
	l.root.walk(nil, func(m int, segs []segment, ep *endpoint) {
		segs = slices.Clone(segs)
		all[m] = append(all[m], segs)
		ep.mu.Lock()
		defer ep.mu.Unlock()
		if keep(ep) {
			ps = append(ps, profile{m, segs, ep.clone()})
		}
	})
	return ps, all
}

func (l *Learner) ready(e *endpoint) bool {
	return int(e.samples) >= l.opt.MinSamples && e.clients.count() >= l.opt.MinClients &&
		time.Duration(e.last-e.first)*time.Second >= l.opt.MinAge
}

func (l *Learner) paramReady(p *param) bool {
	t := p.values()
	t.merge(p.empty)
	return int(t.n) >= l.opt.MinSamples && t.crowd() >= min(l.opt.MinClients, maxCrowd) &&
		time.Duration(p.last-p.first)*time.Second >= l.opt.MinAge
}

// target is one variable a rule can select. Rules select names without regard to case, so
// spellings that differ only in case are judged together.
type target struct {
	name   string // lower case
	body   bool
	origin fields.Origin
}

func (e *endpoint) targets() map[target]*param {
	out := map[target]*param{}
	for key, p := range e.params {
		t := target{lowerASCII(key.name), key.body, key.origin}
		// ARGS_POST does not tell form fields, multipart fields and JSON apart. JSON names
		// start with "json." and stay separate in practice; the other two are one.
		if t.origin == fields.FromMultipart {
			t.origin = fields.FromForm
		}
		if q := out[t]; q != nil {
			q.merge(p)
			continue
		}
		q := *p
		q.enum.entries = slices.Clone(p.enum.entries)
		out[t] = &q
	}
	return out
}

func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// Suggest returns the rules that the profiles support, in a fixed order. Parameters and
// endpoints without enough samples, clients or age are left out, as are those whose names or
// paths cannot be written into a rule safely.
func (l *Learner) Suggest() []Suggestion {
	profiles, all := l.snapshot(l.ready)
	var out []Suggestion
	for _, p := range profiles {
		except, ok := overlaps(p.segs, all[p.method])
		if !ok {
			continue
		}
		targets := p.ep.targets()
		keys := slices.SortedFunc(maps.Keys(targets), func(a, b target) int {
			if c := strings.Compare(a.name, b.name); c != 0 {
				return c
			}
			return int(a.origin)*2 + btoi(a.body) - int(b.origin)*2 - btoi(b.body)
		})
		places := map[string]int{}
		for _, t := range keys {
			places[t.name]++
		}
		for _, t := range keys {
			if q := targets[t]; l.paramReady(q) {
				out = append(out, l.suggestParam(p, except, t, q, places[t.name] > 1)...)
			}
		}
	}
	l.assignIDs(out)
	return slices.DeleteFunc(out, func(s Suggestion) bool { return s.ID == 0 })
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (l *Learner) suggestParam(p profile, except [][]segment, t target, q *param, shared bool) []Suggestion {
	a := q.analyze(&l.opt)
	if !a.hasValues {
		return nil
	}
	// ARGS also catches a parameter moved from the query to the body, but where both are in
	// use each has its own profile.
	collection := "ARGS"
	if shared {
		if collection = "ARGS_GET"; t.body {
			collection = "ARGS_POST"
		}
	}
	variable, err := selector(collection, t.name, t.origin == fields.FromJSON)
	if err != nil {
		return nil
	}
	crowd := q.crowd()
	base := Suggestion{
		Method: methods[p.method], Path: template(p.segs), Param: t.name, In: "query",
		Origin: originName(t.origin), Type: a.typ, Outliers: a.outliers,
		Evidence: Evidence{Samples: int(p.ep.samples), Clients: crowd, Values: a.values,
			First: time.Unix(q.first, 0).UTC(), Last: time.Unix(q.last, 0).UTC(),
			Presence: q.presence(p.ep.samples)},
	}
	if t.body {
		base.In = "body"
	}
	var out []Suggestion
	add := func(kind Kind, operator, trans, what string, flagged int) {
		s := base
		s.Kind = kind
		s.Summary = fmt.Sprintf("%s of %s %s: %s", t.name, s.Method, s.Path, what)
		flagged = min(flagged, a.values)
		s.Evidence.Coverage = 1 - float64(flagged)/float64(a.values)
		s.Effect = Effect{Flagged: flagged, Values: a.values, Text: fmt.Sprintf(
			"would have added a critical score for at most %d of %d observed values (%.2f%%)",
			flagged, a.values, 100*float64(flagged)/float64(a.values))}
		// The id is filled in by assignIDs; rendering now finds out whether it can be done.
		spec := ruleSpec{method: s.Method, path: p.segs, except: except, variable: variable,
			operator: operator, trans: trans, msg: "Learned profile: " + shorten(s.Summary)}
		text, err := spec.text()
		if err != nil {
			return
		}
		s.Rule = text
		out = append(out, s)
	}
	switch a.typ {
	case Text:
		if len(a.forbidden) > 0 && !holdsSecret(t.name) {
			names := make([]string, len(a.forbidden))
			for i, c := range a.forbidden {
				names[i] = classes[c].name
			}
			add(KindChars, a.classPattern(), "t:none", "text without "+strings.Join(names, " or "), a.badClass)
		}
	case Enum:
		add(KindPattern, a.valuePattern(), "t:none",
			fmt.Sprintf("one of %d known values", len(a.enum)), a.badShape+a.badEmpty)
	default:
		what, flagged := string(a.typ), a.badShape+a.badEmpty
		if a.limit > 0 && a.limit <= maxPatternLen {
			what += fmt.Sprintf(" of at most %d characters", a.limit)
			flagged += a.tooLong
		}
		add(KindPattern, a.valuePattern(), "t:none", what, flagged)
	}
	if a.limit > maxPatternLen || a.typ == Text && a.limit > 0 {
		add(KindLength, fmt.Sprintf("@gt %d", a.limit), "t:none,t:length",
			fmt.Sprintf("at most %d bytes long", a.limit), a.tooLong)
	}
	return out
}

// holdsSecret recognises names of passwords and the like. Any character is legitimate there,
// and which ones have been seen so far says nothing about the next.
func holdsSecret(name string) bool {
	for _, s := range []string{"pass", "pwd", "secret"} {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

func shorten(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func originName(o fields.Origin) string {
	switch o {
	case fields.FromQuery:
		return "query"
	case fields.FromForm:
		return "form"
	case fields.FromMultipart:
		return "multipart"
	case fields.FromJSON:
		return "json"
	case fields.FromGraphQL:
		return "graphql"
	}
	return ""
}

// overlaps returns the templates among all that describe paths which also match segs but
// belong to a more specific endpoint, such as /users/me for /users/{id}.
func overlaps(segs []segment, all [][]segment) (out [][]segment, ok bool) {
	for _, o := range all {
		if len(o) != len(segs) || !moreSpecific(o, segs) {
			continue
		}
		if len(out) == maxExcept {
			return nil, false
		}
		out = append(out, o)
	}
	return out, true
}

// moreSpecific reports whether some path matches both templates and the tree would give it to
// a: at the first difference a has the literal.
func moreSpecific(a, b []segment) bool {
	decided := false
	for i := range a {
		switch {
		case a[i] == b[i]:
		case b[i].isParam():
			decided = true
		case a[i].isParam() && decided:
		default:
			return false
		}
	}
	return decided
}

// idPlaceholder is what rules carry before their id is known.
const idPlaceholder = `    "id:0,\`

// assignIDs gives every suggestion its rule id. The id is derived from what the suggestion is
// about, so it does not depend on traffic or on other suggestions unless two collide; the
// assignment is remembered, and saved with the profiles, so that even then it stays.
func (l *Learner) assignIDs(list []Suggestion) {
	l.idMu.Lock()
	defer l.idMu.Unlock()
	keys := make([]string, len(list))
	current := map[string]bool{}
	missing := 0
	for i, s := range list {
		keys[i] = strings.Join([]string{s.Method, s.Path, s.In, s.Origin, string(s.Kind), s.Param}, " ")
		current[keys[i]] = true
		if l.ids[keys[i]] == 0 {
			missing++
		}
	}
	// Ids of suggestions that are no longer made stay reserved while there is room, because
	// their rules may be in use.
	if len(l.ids)+missing > min(l.opt.IDCount, maxIDs) {
		maps.DeleteFunc(l.ids, func(k string, _ int) bool { return !current[k] })
	}
	used := make(map[int]bool, len(l.ids))
	for _, id := range l.ids {
		used[id] = true
	}
	for i, key := range keys {
		id := l.ids[key]
		if id == 0 {
			if len(used) >= min(l.opt.IDCount, maxIDs) {
				continue
			}
			h := sha256.Sum256([]byte(key))
			slot := int(binary.BigEndian.Uint64(h[:8]) % uint64(l.opt.IDCount))
			for used[l.opt.IDBase+slot] {
				slot = (slot + 1) % l.opt.IDCount
			}
			id = l.opt.IDBase + slot
			used[id] = true
			l.ids[key] = id
		}
		list[i].ID = id
		list[i].Rule = strings.Replace(list[i].Rule, idPlaceholder, fmt.Sprintf(`    "id:%d,\`, id), 1)
	}
}

// maxIDs bounds the remembered ids whatever IDCount is.
const maxIDs = 100_000
