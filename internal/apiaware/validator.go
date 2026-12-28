package apiaware

import (
	"fmt"
	"slices"
	"strconv"
	"unicode/utf8"
)

// validator checks values against schemas. Alternatives are tried quietly: only whether
// they match counts, so the first mismatch ends them.
type validator struct {
	findings  []Finding
	quiet     int
	steps     int  // left; every schema applied to a value costs at least one
	exhausted bool // the steps ran out, and nothing after that means anything

	kind, where, root string
}

// start sets what the following values belong to.
func (v *validator) start(kind, where, root string) { v.kind, v.where, v.root = kind, where, root }

// loc is the place of a value below the root, linked upwards so that it costs nothing
// until a finding needs it.
type loc struct {
	up    *loc
	key   string
	index int // used if key is not set by an object
	isKey bool
}

func (l *loc) name(root string) string {
	var parts []string
	for ; l != nil; l = l.up {
		if l.isKey {
			parts = append(parts, l.key)
		} else {
			parts = append(parts, strconv.Itoa(l.index))
		}
	}
	name := root
	for _, p := range slices.Backward(parts) {
		name = joinName(name, p)
	}
	return name
}

// fail records a mismatch and returns false.
func (v *validator) fail(at *loc, format string, args ...any) bool {
	if v.quiet > 0 || v.exhausted || len(v.findings) >= maxFindings {
		return false
	}
	where := v.where
	if at != nil {
		where += " at " + strconv.QuoteToASCII(at.name(""))
	}
	v.findings = append(v.findings, Finding{v.kind, at.name(v.root), where + ": " + fmt.Sprintf(format, args...)})
	return false
}

func (v *validator) spend(n int) bool {
	if v.steps -= n; v.steps < 0 {
		v.exhausted = true
	}
	return !v.exhausted
}

func (v *validator) accepts(s *schema, n node) bool {
	v.quiet++
	ok := v.value(s, &n, nil)
	v.quiet--
	return ok
}

func (v *validator) value(s *schema, n *node, at *loc) bool {
	if !v.spend(1 + len(n.text)/64) {
		return false
	}
	if n.kind == kText {
		return v.text(s, n, at)
	}
	if s.never {
		return v.fail(at, "no value is allowed here")
	}
	if s.nullable && n.kind == kNull {
		return true
	}
	if s.types != 0 && typeOf(n)&s.types == 0 {
		return v.fail(at, "expected %s, got %s", s.typeText, kindName(n))
	}
	ok := true
	// and runs the next check unless the outcome is known and nobody wants details.
	and := func(f func(*schema, *node, *loc) bool) {
		if ok || v.quiet == 0 {
			ok = f(s, n, at) && ok
		}
	}
	if s.hasEnum {
		and(v.enum)
	}
	switch n.kind {
	case kNumber:
		and(v.number)
	case kString:
		and(v.string)
	case kArray:
		and(v.array)
	case kObject:
		and(v.object)
	}
	and(v.combined)
	return ok && !v.exhausted
}

func typeOf(n *node) typeSet {
	switch n.kind {
	case kNull:
		return isNull
	case kBool:
		return isBool
	case kNumber:
		if d, ok := parseDecimal(n.text); ok && d.isInteger() {
			return isInteger
		}
		return isFraction
	case kArray:
		return isArray
	case kObject:
		return isObject
	}
	return isString
}

func kindName(n *node) string {
	switch t := typeOf(n); t {
	case isFraction:
		return "number"
	default:
		for name, set := range typeNames {
			if set == t {
				return name
			}
		}
	}
	return "unknown"
}

// text checks a value that arrived as text. It is valid if it is valid as a string or as
// the number, boolean or null that it spells.
func (v *validator) text(s *schema, n *node, at *loc) bool {
	str := node{kind: kString, text: n.text}
	var other *node
	switch {
	case n.text == "true" || n.text == "false":
		other = &node{kind: kBool, text: n.text}
	case n.text == "null":
		other = &node{kind: kNull, text: n.text}
	case n.text != "" && scanNumber(n.text, 0) == len(n.text):
		other = &node{kind: kNumber, text: n.text}
	}
	if other == nil {
		return v.value(s, &str, at)
	}
	if v.accepts(s, *other) || v.accepts(s, str) {
		return true
	}
	if v.quiet > 0 {
		return false
	}
	// Explain the reading that the schema was made for.
	if typeOf(other)&s.mask != 0 {
		return v.value(s, other, at)
	}
	return v.value(s, &str, at)
}

func (v *validator) enum(s *schema, n *node, at *loc) bool {
	if n.kind == kFile {
		return true
	}
	text := n.canonical()
	if !v.spend(len(text) / 16) {
		return false
	}
	return slices.Contains(s.enum, text) || v.fail(at, "expected one of %s", s.enumText)
}

func (v *validator) number(s *schema, n *node, at *loc) bool {
	if s.min == nil && s.max == nil && s.minOpen == nil && s.maxOpen == nil && s.multipleOf == nil {
		return true
	}
	if !v.spend(len(n.text) / 16) {
		return false
	}
	d, _ := parseDecimal(n.text)
	ok := true
	expect := func(holds bool, what string, bound *decimal) {
		if !holds {
			ok = v.fail(at, "expected a number %s %s", what, bound.source)
		}
	}
	if s.min != nil {
		expect(d.cmp(*s.min) >= 0, "not less than", s.min)
	}
	if s.max != nil {
		expect(d.cmp(*s.max) <= 0, "not greater than", s.max)
	}
	if s.minOpen != nil {
		expect(d.cmp(*s.minOpen) > 0, "greater than", s.minOpen)
	}
	if s.maxOpen != nil {
		expect(d.cmp(*s.maxOpen) < 0, "less than", s.maxOpen)
	}
	if s.multipleOf != nil {
		expect(d.multipleOf(*s.multipleOf), "that is a multiple of", s.multipleOf)
	}
	return ok
}

func (v *validator) string(s *schema, n *node, at *loc) bool {
	ok := true
	if s.minLen >= 0 || s.maxLen >= 0 {
		size := utf8.RuneCountInString(n.text)
		if size < s.minLen {
			ok = v.fail(at, "expected at least %d characters, got %d", s.minLen, size)
		}
		if s.maxLen >= 0 && size > s.maxLen {
			ok = v.fail(at, "expected at most %d characters, got %d", s.maxLen, size)
		}
	}
	if s.format != "" && !formats[s.format](n.text) {
		ok = v.fail(at, "expected the format %s", s.format)
	}
	if s.pattern != nil {
		if !v.spend(len(n.text) / 16) {
			return false
		}
		if !s.pattern.MatchString(n.text) {
			ok = v.fail(at, "expected a match of the pattern %s", clip(s.pattern.String()))
		}
	}
	return ok
}

func (v *validator) array(s *schema, n *node, at *loc) bool {
	ok := true
	if len(n.kids) < s.minItems {
		ok = v.fail(at, "expected at least %d items, got %d", s.minItems, len(n.kids))
	}
	if s.maxItems >= 0 && len(n.kids) > s.maxItems {
		return v.fail(at, "expected at most %d items, got %d", s.maxItems, len(n.kids))
	}
	if s.unique {
		seen := make(map[string]struct{}, len(n.kids))
		for i := range n.kids {
			key := n.kids[i].val.canonical()
			if !v.spend(1 + len(key)/16) {
				return false
			}
			if _, dup := seen[key]; dup {
				ok = v.fail(at, "expected items that differ from each other")
				break
			}
			seen[key] = struct{}{}
		}
	}
	here := loc{up: at}
	for i := range n.kids {
		sub := s.items
		if i < len(s.prefix) {
			sub = s.prefix[i]
		}
		if sub == nil {
			continue
		}
		here.index = i
		if !v.value(sub, &n.kids[i].val, &here) {
			ok = false
			if v.stop() {
				return false
			}
		}
	}
	return ok
}

// stop reports whether further mismatches would not be recorded.
func (v *validator) stop() bool {
	return v.quiet > 0 || v.exhausted || len(v.findings) >= maxFindings
}

func (v *validator) object(s *schema, n *node, at *loc) bool {
	ok := true
	if len(n.kids) < s.minProps {
		ok = v.fail(at, "expected at least %d properties, got %d", s.minProps, len(n.kids))
	}
	if s.maxProps >= 0 && len(n.kids) > s.maxProps {
		return v.fail(at, "expected at most %d properties, got %d", s.maxProps, len(n.kids))
	}
	if len(s.required) > 0 {
		ok = v.required(s, n, at) && ok
	}
	if s.props == nil && s.patternProps == nil && s.additional == nil {
		return ok
	}
	here := loc{up: at, isKey: true}
	for i := range n.kids {
		m := &n.kids[i]
		here.key = m.key
		if !v.member(s, m, &here, at) {
			ok = false
			if v.stop() {
				return false
			}
		}
	}
	return ok
}

func (v *validator) required(s *schema, n *node, at *loc) bool {
	if !v.spend(len(n.kids)/16 + len(s.required)/16) {
		return false
	}
	have := make(map[string]struct{}, len(n.kids))
	for i := range n.kids {
		have[n.kids[i].key] = struct{}{}
	}
	ok := true
	for _, name := range s.required {
		if _, found := have[name]; found {
			continue
		}
		// Properties that only responses carry are not required of requests.
		if p := s.props[name]; p != nil && p.readOnly {
			continue
		}
		ok = v.fail(at, "property %s is required", clip(name))
	}
	return ok
}

func (v *validator) member(s *schema, m *member, here, parent *loc) bool {
	ok, known := true, false
	if sub := s.props[m.key]; sub != nil {
		known = true
		ok = v.value(sub, &m.val, here)
	}
	for _, p := range s.patternProps {
		if !v.spend(1 + len(m.key)/16) {
			return false
		}
		if p.re == nil || p.re.MatchString(m.key) {
			known = true
			ok = v.value(p.s, &m.val, here) && ok
		}
	}
	if known || s.additional == nil {
		return ok
	}
	if s.additional.never {
		return v.fail(parent, "property %s is not described", clip(m.key))
	}
	return v.value(s.additional, &m.val, here)
}

// combined checks the schemas that apply to the same value.
func (v *validator) combined(s *schema, n *node, at *loc) bool {
	ok := true
	if s.ref != nil {
		ok = v.value(s.ref, n, at)
	}
	for _, sub := range s.allOf {
		if !ok && v.quiet > 0 {
			return false
		}
		ok = v.value(sub, n, at) && ok
	}
	if len(s.anyOf) > 0 && !slices.ContainsFunc(s.anyOf, func(sub *schema) bool { return v.accepts(sub, *n) }) {
		ok = v.fail(at, "expected a match of at least one of the %d schemas in anyOf", len(s.anyOf))
	}
	if len(s.oneOf) > 0 {
		matches := 0
		for _, sub := range s.oneOf {
			if v.accepts(sub, *n) {
				matches++
			}
		}
		if matches != 1 {
			ok = v.fail(at, "expected a match of exactly one of the %d schemas in oneOf, got %d", len(s.oneOf), matches)
		}
	}
	if s.not != nil && v.accepts(s.not, *n) {
		ok = v.fail(at, "the value matches a schema that is excluded by not")
	}
	return ok
}
