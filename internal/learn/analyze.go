package learn

import (
	"fmt"
	"slices"
)

// Outlier is something a few requests had in common that was left out of the profile.
type Outlier struct {
	What    string `json:"what"` // for example "text", "length over 64" or "angle brackets"
	Values  int    `json:"values"`
	Clients int    `json:"clients"` // estimate
}

// analysis is what the counters of a parameter say about its values.
type analysis struct {
	typ       Type
	enum      []string // if typ is Enum, sorted
	empty     bool     // empty values are normal
	limit     int      // longest normal value with headroom, in bytes; 0: none
	forbidden []class  // for Text: classes that do not normally occur

	values    int // observed values, empty ones included
	badShape  int // values outside typ
	tooLong   int // values longer than limit
	badClass  int // values with a forbidden class, at most
	badEmpty  int // empty values if they are not normal
	outliers  []Outlier
	hasValues bool
}

// analyze separates what is normal from what is rare. Rare things are never folded in.
func (p *param) analyze(opt *Options) (a analysis) {
	total := p.supported(opt)
	all := p.values()
	a.values = int(all.n) + int(p.empty.n)
	a.empty = opt.normal(p.empty, satAdd(total, p.empty.n))
	if !a.empty && p.empty.n > 0 {
		a.badEmpty = int(p.empty.n)
		a.report("empty", p.empty)
	}
	if total == 0 {
		return a
	}
	a.hasValues = true

	var normal shapeSet
	for i, t := range p.shapes {
		if opt.normal(t, total) {
			normal |= 1 << i
		}
	}
	if normal == 0 {
		normal = setOf(shapeText)
	}
	var covers shapeSet
	a.typ, covers = narrowest(normal)
	for i, t := range p.shapes {
		if !covers.has(shape(i)) && t.n > 0 {
			a.badShape += int(t.n)
			a.report(shapeNames[i], t)
		}
	}
	if a.typ == Token || a.typ == Text {
		p.analyzeEnum(&a, total, all, opt)
	}
	if a.typ.variableLength() {
		p.analyzeLength(&a, total, opt)
	}
	if a.typ == Text {
		for c, t := range p.classes {
			if opt.normal(t, total) {
				continue
			}
			a.forbidden = append(a.forbidden, class(c))
			if t.n > 0 {
				a.badClass = min(a.badClass+int(t.n), int(all.n))
				a.report(classes[c].name, t)
			}
		}
	}
	return a
}

func (a *analysis) report(what string, t tally) {
	a.outliers = append(a.outliers, Outlier{what, int(t.n), t.crowd()})
}

// supported counts the values whose shape enough clients sent. Shares are taken of this, so
// that one client sending odd values does not make the others' values look rare.
func (p *param) supported(opt *Options) (n uint32) {
	for _, t := range p.shapes {
		if t.crowd() >= opt.OutlierClients {
			n = satAdd(n, t.n)
		}
	}
	return n
}

// normal reports whether t is common enough among total values to be part of a profile.
func (o *Options) normal(t tally, total uint32) bool {
	return t.n > 0 && t.crowd() >= o.OutlierClients && float64(t.n) >= o.OutlierShare*float64(total)
}

func (p *param) analyzeEnum(a *analysis, total uint32, all tally, opt *Options) {
	if p.enum.closed {
		return
	}
	var members []string
	rest := p.enum.rest
	for _, x := range p.enum.entries {
		if x.text != "" && opt.normal(x.tally, total) {
			members = append(members, x.text)
		} else {
			rest.merge(x.tally)
		}
	}
	// A single value may just be the only one seen so far.
	if len(members) < 2 || opt.normal(rest, total) {
		return
	}
	slices.Sort(members)
	*a = analysis{typ: Enum, enum: members, empty: a.empty, hasValues: true,
		values: a.values, badEmpty: a.badEmpty}
	if a.badEmpty > 0 {
		a.report("empty", p.empty)
	}
	if rest.n > 0 {
		a.badShape = int(min(rest.n, all.n))
		a.report("other values", rest)
	}
}

// minLimit keeps short numbers such as page=1 from producing limits that the next page breaks.
const minLimit = 8

func (p *param) analyzeLength(a *analysis, total uint32, opt *Options) {
	top, tail := openLen, tally{}
	for ; top >= 0; top-- {
		tail.merge(p.lens[top])
		if opt.normal(tail, total) {
			break
		}
	}
	if top < 0 || top+1 >= openLen {
		return
	}
	// One bucket of headroom: the limit is two to four times the longest normal value.
	limit := top + 1
	for bucketBound(limit) < minLimit {
		limit++
	}
	a.limit = bucketBound(limit)
	var long tally
	for b := limit + 1; b < numLens; b++ {
		long.merge(p.lens[b])
	}
	if long.n > 0 {
		a.tooLong = int(long.n)
		a.report(fmt.Sprintf("length over %d", a.limit), long)
	}
}
