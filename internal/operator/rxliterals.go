package operator

import (
	"math"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxExact    = 256  // strings an expression may stand for before they are cut off
	maxClass    = 16   // characters of a class that is spelled out
	maxLiterals = 2048 // in a result
)

// minLength returns a number of bytes that every match has at least. Any character counts as
// one byte, because it may be an invalid one.
func minLength(re *syntax.Regexp) int {
	n := 0
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		n = 1
	case syntax.OpCapture, syntax.OpPlus:
		n = minLength(re.Sub[0])
	case syntax.OpRepeat:
		n = re.Min * minLength(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			n += minLength(sub)
		}
	case syntax.OpAlternate:
		n = minLength(re.Sub[0])
		for _, sub := range re.Sub[1:] {
			n = min(n, minLength(sub))
		}
	}
	return n
}

// requiredLiterals returns strings of which every text that matches re contains at least one,
// after ASCII lower-casing. It returns nil if there is no useful set.
//
// Only ASCII is used where the tree is about characters. Those bytes are the same however
// the value is read, so the result holds for both ways in which rx may try a value.
func requiredLiterals(re *syntax.Regexp, bytewise bool) []string {
	w := literalWalker{bytewise: bytewise, exact: []string{""}}
	w.visit(re)
	w.cut()
	return withoutLonger(w.best)
}

// literalWalker reads a sequence from left to right.
type literalWalker struct {
	bytewise bool
	// exact holds all strings that the part read since the last cut can stand for, in lower
	// case. That part is contiguous in the text.
	exact []string
	isCut bool     // something was cut off
	best  []string // the best set found so far; every match contains one of it
}

// cut ends the contiguous part, because something not spelled out follows.
func (w *literalWalker) cut() {
	w.consider(w.exact)
	w.exact = []string{""}
	w.isCut = true
}

func (w *literalWalker) consider(set []string) {
	r := rarity(set)
	if r < 0 {
		return
	}
	if r > rarity(w.best) {
		w.best = set
	}
	// \s+select gives one literal per kind of space. "select" alone is as good and shorter.
	for _, strip := range []func(string) string{
		func(s string) string { return s[1:] },
		func(s string) string { return s[:len(s)-1] },
	} {
		short := make([]string, len(set))
		for i, s := range set {
			short[i] = strip(s)
		}
		if short = unique(short); len(short) < len(set) && rarity(short) > rarity(w.best) {
			w.best = short
		}
	}
}

// rarity estimates how seldom a text contains one of the set. It is negative if the set is
// of no use as a prefilter.
func rarity(set []string) float64 {
	if len(set) == 0 || len(set) > maxLiterals {
		return -1
	}
	p := 0.0
	for _, s := range set {
		if len(s) < 2 {
			return -1
		}
		p += math.Pow(30, -float64(min(len(s), 6)))
	}
	return 1 / p
}

// follow appends each of next to each exact string.
func (w *literalWalker) follow(next []string) {
	if len(w.exact)*len(next) > maxExact {
		w.cut()
		w.exact = next
		return
	}
	joined := make([]string, 0, len(w.exact)*len(next))
	for _, a := range w.exact {
		for _, b := range next {
			joined = append(joined, a+b)
		}
	}
	w.exact = joined
}

func (w *literalWalker) visit(re *syntax.Regexp) {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		// They match between characters, so the text around them stays contiguous.
	case syntax.OpLiteral, syntax.OpCharClass:
		for _, set := range w.spell(re) {
			if set == nil {
				w.cut()
			} else {
				w.follow(set)
			}
		}
	case syntax.OpCapture, syntax.OpConcat:
		for _, sub := range re.Sub {
			w.visit(sub)
		}
	case syntax.OpAlternate:
		w.branch(re.Sub)
	case syntax.OpQuest:
		w.branch([]*syntax.Regexp{re.Sub[0], {Op: syntax.OpEmptyMatch}})
	case syntax.OpPlus:
		w.visit(re.Sub[0])
		w.cut()
		// The last repetition is contiguous with what follows. Only simple atoms are read
		// twice, else nested repetitions would take exponential time.
		if op := re.Sub[0].Op; op == syntax.OpLiteral || op == syntax.OpCharClass {
			w.visit(re.Sub[0])
		}
	default: // * and what is not spelled out
		w.cut()
	}
}

// branch reads alternatives, each as a continuation of the text so far.
func (w *literalWalker) branch(subs []*syntax.Regexp) {
	var exact, required []string
	allExact, allRequired := true, true
	for _, sub := range subs {
		b := literalWalker{bytewise: w.bytewise, exact: w.exact}
		b.visit(sub)
		if b.isCut {
			allExact = false
		} else {
			exact = append(exact, b.exact...)
		}
		b.consider(b.exact)
		if b.best == nil {
			allRequired = false
		}
		required = append(required, b.best...)
	}
	if allExact && len(exact) <= maxExact {
		w.exact = unique(exact)
		return
	}
	if allRequired {
		w.consider(unique(required))
	}
	w.cut()
}

func unique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

// spell returns, for each character of a literal or class, the strings it can stand for, or
// nil if those are too many or not certain.
func (w *literalWalker) spell(re *syntax.Regexp) [][]string {
	if re.Op == syntax.OpLiteral {
		sets := make([][]string, len(re.Rune))
		for i, r := range re.Rune {
			if re.Flags&syntax.FoldCase == 0 || foldsWithinASCII(r) {
				sets[i] = w.char(nil, r)
			}
		}
		return sets
	}
	var set []string
	for i := 0; i < len(re.Rune); i += 2 {
		if re.Rune[i+1]-re.Rune[i] >= 2*maxClass {
			return [][]string{nil}
		}
		for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
			if set = w.char(set, r); set == nil {
				return [][]string{nil}
			}
		}
	}
	if set = unique(set); len(set) > maxClass {
		set = nil
	}
	return [][]string{set}
}

// char adds r in lower case to set, or returns nil if its bytes in a value are not certain.
func (w *literalWalker) char(set []string, r rune) []string {
	if r >= utf8.RuneSelf && (!w.bytewise || r > 0xff) {
		return nil
	}
	b := byte(r)
	if b-'A' < 26 {
		b |= 0x20
	}
	return append(set, string([]byte{b}))
}

// withoutLonger drops every literal that contains another one of the set, which is redundant.
func withoutLonger(set []string) []string {
	if set == nil {
		return nil
	}
	set = unique(slices.Clone(set))
	slices.SortStableFunc(set, func(a, b string) int { return len(a) - len(b) })
	var kept []string
	for _, s := range set {
		if !slices.ContainsFunc(kept, func(k string) bool { return strings.Contains(s, k) }) {
			kept = append(kept, s)
		}
	}
	return kept
}
