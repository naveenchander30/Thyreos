package engine

import (
	"math"
	"strconv"
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/internal/operator"
	"github.com/naveenchander30/thyreos/seclang"
)

// view is the values of one kind after one pipeline, with the union of their candidate
// checks. If a check is not in the union, none of the values can match it.
type view struct {
	stamp uint32 // valid while equal to the transaction's stamp for the kind
	strs  []int32
	any   []uint64
}

// removedTarget is a ctl:ruleRemoveTarget in force.
type removedTarget struct {
	rule int
	coll string
	sel  *selector
}

type matchedValue struct{ name, value string }

// runPhase evaluates the rules of a phase in order.
func (tx *transaction) runPhase(phase int) {
	list := tx.c.phases[phase]
	for i := 0; i < len(list); i++ {
		if tx.stopped(phase) {
			return
		}
		r := list[i]
		if tx.removed != nil && tx.removed[r.num>>6]&(1<<(r.num&63)) != 0 {
			continue
		}
		if !tx.evalRule(r) {
			continue
		}
		if r.skipTo >= 0 {
			i = r.skipTo - 1
		}
	}
}

func (tx *transaction) stopped(phase int) bool {
	if tx.engineOff || tx.work.Exceeded {
		return true
	}
	return phase != 5 && (tx.interrupted || tx.allowed)
}

// evalRule evaluates a starter rule and its chain, and applies its disruptive action.
func (tx *transaction) evalRule(r *rule) bool {
	tx.matched = tx.matched[:0]
	tx.scoreAdded = 0
	first := len(tx.matches)
	for link := r; link != nil; link = link.next {
		if link != r && tx.engineOff {
			return false
		}
		if !tx.evalLink(link, r) {
			return false
		}
	}
	if r.next != nil && r.src.Log {
		// A chain is one match, reported with what its last link saw.
		tx.report(r, tx.expand(&r.msg), tx.matchedVarName, tx.matchedVar, tx.matchedOrigin, tx.scoreAdded)
	}
	if len(tx.matches) == first && r.src.Log && r.always && r.next == nil {
		tx.report(r, tx.expand(&r.msg), "", "", fields.FromUnknown, tx.scoreAdded)
	}
	switch r.src.Disposition {
	case seclang.Allow:
		if !tx.detectionOnly {
			tx.allowed = true
		}
	case seclang.Deny, seclang.Drop:
		if tx.wouldBlock == nil {
			status := r.src.Status
			if status == 0 {
				status = 403
			}
			tx.wouldBlock = &interruption{rule: r.id, status: status, reason: tx.expand(&r.msg)}
		}
		if !tx.detectionOnly {
			tx.interrupted = true
		}
	}
	return true
}

// evalLink tests one link against all its targets. As in ModSecurity, its non-disruptive
// actions run once for every value that matches, even if a later link then fails.
func (tx *transaction) evalLink(r, starter *rule) bool {
	tx.spend(ruleCost)
	if r.always {
		tx.act(r)
		return true
	}
	matched := false
	for i := range r.targets {
		t := &r.targets[i]
		switch {
		case t.count:
			if tx.testDynamic(r, starter, t, t.sel.name, strconv.Itoa(tx.count(r, t)), false) {
				matched = true
			}
		case t.kinds[0] == kTX:
			if tx.evalTX(r, starter, t) {
				matched = true
			}
		case t.kinds[0] == kMatchedVars, t.kinds[0] == kMatchedVarsNames:
			// Matches of this very link are appended while it runs: look only at the
			// ones that were there before.
			n := len(tx.matched)
			for j := 0; j < n; j++ {
				m := tx.matched[j]
				_, key, _ := strings.Cut(m.name, ":")
				if !t.sel.match(strings.ToLower(key)) {
					continue
				}
				v := m.value
				if t.kinds[0] == kMatchedVarsNames {
					v = m.name
				}
				if tx.testDynamic(r, starter, t, m.name, v, true) {
					matched = true
				}
			}
		case t.kinds[0] > lastStatic:
			if t.kinds[0] != kEmpty && tx.testDynamic(r, starter, t, "", tx.dynamic(t.kinds[0]), false) {
				matched = true
			}
		default:
			for _, k := range t.kinds {
				if tx.evalStatic(r, starter, t, k) {
					matched = true
				}
			}
		}
	}
	return matched
}

// evalStatic tests the values of a static kind, using everything already known about them.
func (tx *transaction) evalStatic(r, starter *rule, t *target, k kind) bool {
	items := tx.items[k]
	if len(items) == 0 {
		return false
	}
	matched := false
	if r.multi {
		for i := range items {
			it := &items[i]
			if !tx.selected(r, t, it) {
				continue
			}
			s := it.str
			if tx.testString(r, starter, t, it, s) {
				matched = true
			}
			for _, id := range r.transforms {
				out := tx.transform(id, s)
				if out != s {
					s = out
					if tx.testString(r, starter, t, it, s) {
						matched = true
					}
				}
			}
		}
		return matched
	}
	v := tx.view(r, k)
	skippable := r.check >= 0 && !r.negate
	if skippable && v.any[r.check>>6]&(1<<(r.check&63)) == 0 {
		return false
	}
	tx.spend(len(items))
	for i := range items {
		s := v.strs[i]
		if skippable {
			w := int(s)*tx.c.words + r.check>>6
			if tx.tab.maybe[w]&(1<<(r.check&63)) == 0 {
				continue
			}
		}
		if !tx.selected(r, t, &items[i]) {
			continue
		}
		if tx.testString(r, starter, t, &items[i], s) {
			matched = true
		}
		if tx.work.Exceeded {
			break
		}
	}
	return matched
}

func (tx *transaction) transform(id int, s int32) int32 {
	out, cost := tx.tab.apply(id, tx.c.transforms[id], s)
	tx.spend(cost)
	return out
}

// view returns the values of kind k as rule r's pipeline leaves them.
func (tx *transaction) view(r *rule, k kind) *view {
	v := &tx.views[r.pipeline*int(lastStatic)+int(k)]
	if v.stamp == tx.stamps[k] {
		return v
	}
	v.stamp = tx.stamps[k]
	v.strs = v.strs[:0]
	if v.any == nil {
		v.any = make([]uint64, tx.c.words)
	}
	clear(v.any)
	for i := range tx.items[k] {
		s := tx.items[k][i].str
		tx.spend(valueCost * (1 + len(r.transforms)))
		for _, id := range r.transforms {
			s = tx.transform(id, s)
		}
		v.strs = append(v.strs, s)
		bits, cost := tx.tab.candidates(s)
		tx.spend(cost)
		for w := range bits {
			v.any[w] |= bits[w]
		}
	}
	return v
}

// selected applies the selector, the rule's exclusions and those made by ctl.
func (tx *transaction) selected(r *rule, t *target, it *item) bool {
	if t.sel.all && len(t.exclude) == 0 && len(tx.removedTargets) == 0 {
		return true
	}
	return (t.sel.match(it.key) || it.alias != "" && t.sel.match(it.alias)) && !tx.excluded(r, t, it.key)
}

func (tx *transaction) excluded(r *rule, t *target, lower string) bool {
	for i := range t.exclude {
		if t.exclude[i].match(lower) {
			return true
		}
	}
	for i := range tx.removedTargets {
		x := &tx.removedTargets[i]
		if x.rule == r.num && x.coll == t.display && x.sel.match(lower) {
			return true
		}
	}
	return false
}

func (tx *transaction) count(r *rule, t *target) int {
	n := 0
	each := func(key string) {
		if t.sel.match(key) && !tx.excluded(r, t, key) {
			n++
		}
	}
	for _, k := range t.kinds {
		switch {
		case k == kTX:
			if t.slot >= 0 {
				if tx.slots[t.slot].set {
					n++
				}
				continue
			}
			tx.eachTX(func(name string, _ *txVar) { each(name) })
		case k == kMatchedVars || k == kMatchedVarsNames:
			n += len(tx.matched)
		case k == kEmpty:
		case k > lastStatic:
			n++
		default:
			for i := range tx.items[k] {
				if !tx.items[k][i].extra {
					each(tx.items[k][i].key)
				}
			}
		}
	}
	return n
}

func (tx *transaction) eachTX(f func(string, *txVar)) {
	for i := range tx.slots {
		if tx.slots[i].set {
			f(tx.c.slots.names[i], &tx.slots[i])
		}
	}
	for _, name := range tx.extraNames {
		if v := tx.extra[name]; v.set {
			f(name, v)
		}
	}
}

func (tx *transaction) evalTX(r, starter *rule, t *target) bool {
	if t.slot >= 0 {
		v := &tx.slots[t.slot]
		if !v.set {
			return false
		}
		// The usual case, a counter compared with a limit, needs no text at all.
		if r.num1 != notNumeric && v.isNum && len(r.transforms) == 0 && !r.multi {
			tx.spend(1)
			if compare(r.num1, v.num, tx.number(&r.arg)) == r.negate {
				return false
			}
			tx.hit(r, starter, "TX:"+t.sel.name, v.String(), fields.FromUnknown)
			return true
		}
		return tx.testDynamic(r, starter, t, t.sel.name, v.String(), false)
	}
	// Collect first: the actions of a match may add variables.
	var found []matchedValue
	tx.eachTX(func(name string, v *txVar) {
		if t.sel.match(name) && !tx.excluded(r, t, name) {
			found = append(found, matchedValue{name, v.String()})
		}
	})
	matched := false
	for _, f := range found {
		if tx.testDynamic(r, starter, t, f.name, f.value, false) {
			matched = true
		}
	}
	return matched
}

func (tx *transaction) number(m *macro) int {
	if len(m.parts) == 1 && m.parts[0].slot >= 0 {
		return tx.slots[m.parts[0].slot].Int()
	}
	return toInt(tx.expand(m))
}

func compare(op numericOp, a, b int) bool {
	switch op {
	case opEq:
		return a == b
	case opGe:
		return a >= b
	case opGt:
		return a > b
	case opLe:
		return a <= b
	default:
		return a < b
	}
}

// testDynamic tests a value that is not in the string table. fullName says that name
// already includes the variable.
func (tx *transaction) testDynamic(r, starter *rule, t *target, name, v string, fullName bool) bool {
	if !fullName {
		if t.named && name != "" {
			name = t.display + ":" + name
		} else {
			name = t.display
		}
	}
	try := func(v string) bool {
		if tx.test(r, v) == r.negate {
			return false
		}
		tx.hit(r, starter, name, v, fields.FromUnknown)
		return true
	}
	matched := r.multi && try(v)
	for _, id := range r.transforms {
		out := tx.c.transforms[id](v)
		tx.spend(len(v))
		if r.multi && out != v && try(out) {
			matched = true
		}
		v = out
	}
	if !r.multi && try(v) {
		matched = true
	}
	return matched
}

// testString tests entry s of the string table and remembers a failure.
func (tx *transaction) testString(r, starter *rule, t *target, it *item, s int32) bool {
	var known []uint64
	if r.check >= 0 {
		var cost int
		known, cost = tx.tab.candidates(s)
		tx.spend(cost)
		if known[r.check>>6]&(1<<(r.check&63)) == 0 {
			if !r.negate {
				return false
			}
			known = nil // certain not to match, so the negated rule does
			tx.hitItem(r, starter, t, it, s)
			return true
		}
	}
	v := tx.tab.strs[s]
	ok := tx.test(r, v)
	if !ok && known != nil {
		known[r.check>>6] &^= 1 << (r.check & 63)
	}
	if ok == r.negate {
		return false
	}
	tx.hitItem(r, starter, t, it, s)
	return true
}

func (tx *transaction) hitItem(r, starter *rule, t *target, it *item, s int32) {
	name := t.display
	if t.named {
		name += ":" + it.name
	}
	tx.hit(r, starter, name, tx.tab.strs[s], it.origin)
}

// test runs the rule's operator, before negation, and stores captures.
func (tx *transaction) test(r *rule, v string) bool {
	tx.spend(len(v) + callCost)
	if r.num1 != notNumeric {
		return compare(r.num1, toInt(v), tx.number(&r.arg))
	}
	in := operator.Input{Value: v, Arg: tx.expand(&r.arg), Capture: r.capture && !r.negate}
	if !r.op.Match(&in) {
		return false
	}
	if in.Capture {
		for i := 0; i < in.NCaptures && i < 10; i++ {
			tx.slots[i] = strVar(in.Captures[i])
		}
	}
	return true
}

// Fixed costs, in the unit of one byte read. They are measured, so that a thousand tiny fields
// use up the limit about as fast as one large field that takes the same time.
const (
	callCost  = 100 // calling an operator
	ruleCost  = 20  // looking at a rule at all
	valueCost = 10  // one value in one step of a pipeline
)

func (tx *transaction) spend(n int) {
	tx.work.Used += int64(n)
	if tx.work.Limit > 0 && tx.work.Used > tx.work.Limit {
		tx.work.Exceeded = true
	}
}

// hit records a matching value and runs the link's non-disruptive actions.
func (tx *transaction) hit(r, starter *rule, name, value string, origin fields.Origin) {
	tx.matchedVar, tx.matchedVarName, tx.matchedOrigin = value, name, origin
	if len(tx.matched) < maxMatchedVars {
		tx.matched = append(tx.matched, matchedValue{name, value})
	}
	before := tx.scoreAdded
	tx.act(r)
	if r == starter && r.next == nil && r.src.Log {
		tx.report(r, tx.expand(&r.msg), name, value, origin, tx.scoreAdded-before)
	}
}

const (
	maxMatchedVars = 1000
	maxReported    = 200 // matches kept per transaction
	maxValue       = 200 // bytes of a value kept in a report
)

func (tx *transaction) act(r *rule) {
	for i := range r.sets {
		tx.set(&r.sets[i])
	}
	for i := range r.ctls {
		tx.control(&r.ctls[i])
	}
}

func (tx *transaction) set(sv *setVar) {
	var v *txVar
	if sv.slot >= 0 {
		v = &tx.slots[sv.slot]
	} else {
		name := strings.ToLower(tx.expand(&sv.key))
		if name == "" {
			return
		}
		if v = tx.storeTX(name); v == nil {
			return
		}
	}
	switch sv.op {
	case seclang.Unset:
		*v = txVar{}
	case seclang.Assign:
		*v = strVar(tx.expand(&sv.value))
	default:
		n := tx.number(&sv.value)
		if sv.op == seclang.Subtract {
			n = -n
		}
		old := v.Int()
		sum := old + n
		if (n > 0 && sum < old) || (n < 0 && sum > old) {
			sum = math.MaxInt
			if n < 0 {
				sum = math.MinInt
			}
		}
		*v = numVar(sum)
		if sv.isScore {
			tx.scoreAdded += n
		}
	}
}

func (tx *transaction) control(x *ctl) {
	switch x.kind {
	case ctlRemoveRules:
		if tx.removed == nil {
			tx.removed = make([]uint64, (len(tx.c.rules)+63)/64)
		}
		for _, n := range x.rules {
			tx.removed[n>>6] |= 1 << (n & 63)
		}
	case ctlRemoveTarget:
		for _, n := range x.rules {
			dup := false
			for _, old := range tx.removedTargets {
				dup = dup || (old.rule == n && old.sel == &x.sel)
			}
			if !dup {
				tx.removedTargets = append(tx.removedTargets, removedTarget{n, x.coll, &x.sel})
			}
		}
	case ctlBodyProcessor:
		if tx.phase <= 1 {
			tx.parsed.BodyProcessor = x.value
		}
	case ctlForceBody:
		tx.forceBody = strings.EqualFold(x.value, "On")
	case ctlEngine:
		tx.engineOff = strings.EqualFold(x.value, "Off")
		tx.detectionOnly = tx.e.mode == Detect || strings.EqualFold(x.value, "DetectionOnly")
	}
}

var severities = [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func (tx *transaction) report(r *rule, msg, field, value string, origin fields.Origin, score int) {
	if len(tx.matches) >= maxReported {
		return
	}
	m := Match{RuleID: r.id, Message: msg, ParanoiaLevel: r.paran, Tags: r.src.Tags,
		Field: field, Origin: originNames[origin], Value: clip(value), Transforms: r.src.Transforms, ScoreAdded: score, Data: strings.Clone(tx.expand(&r.data))}
	if s := r.src.Severity; s >= 0 && s < len(severities) {
		m.Severity = severities[s]
	}
	tx.matches = append(tx.matches, m)
}

// clip copies the start of a value, so that a report does not keep a whole body alive.
func clip(s string) string {
	if len(s) > maxValue {
		s = s[:maxValue]
	}
	return strings.Clone(s)
}
