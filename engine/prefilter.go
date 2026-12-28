package engine

import (
	"math/bits"
	"regexp/syntax"
	"unicode"

	"github.com/naveenchander30/thyreos/internal/operator"
)

// A check is a distinct operator with its argument. Many rules at different paranoia levels
// share one, and its result for a given string never changes.

// literalIndex maps the literals of all checks to the checks that need them.
type literalIndex struct {
	set    *operator.LiteralSet
	words  int
	needed [][]uint64 // per literal: the checks that contain it
}

// prefilter clears from out every check that provably cannot match v.
func (c *compiled) prefilter(v string, out, hits []uint64) {
	copy(out, c.always)
	if c.literals.set != nil && len(v) >= 2 {
		clear(hits)
		c.literals.set.Scan(v, hits)
		for w, word := range hits {
			for word != 0 {
				lit := w*64 + bits.TrailingZeros64(word)
				word &= word - 1
				for i, m := range c.literals.needed[lit] {
					out[i] |= m
				}
			}
		}
	}
	if len(c.byteNeeds) == 0 {
		return
	}
	var present byteSet
	for i := 0; i < len(v); i++ {
		present.add(v[i])
	}
	for i := range c.byteNeeds {
		n := &c.byteNeeds[i]
		if out[n.check>>6]&(1<<(n.check&63)) == 0 {
			continue
		}
		if len(v) < n.minLen || !n.satisfied(&present) {
			out[n.check>>6] &^= 1 << (n.check & 63)
		}
	}
}

// byteSet is a set of byte values.
type byteSet [4]uint64

func (s *byteSet) add(b byte)            { s[b>>6] |= 1 << (b & 63) }
func (s *byteSet) has(b byte) bool       { return s[b>>6]&(1<<(b&63)) != 0 }
func (s *byteSet) meets(o *byteSet) bool { return s[0]&o[0]|s[1]&o[1]|s[2]&o[2]|s[3]&o[3] != 0 }
func (s *byteSet) size() int {
	return bits.OnesCount64(s[0]) + bits.OnesCount64(s[1]) + bits.OnesCount64(s[2]) + bits.OnesCount64(s[3])
}

func (s *byteSet) union(o *byteSet) {
	for i := range s {
		s[i] |= o[i]
	}
}

// byteNeed says that a check can only match a string of at least minLen bytes that contains
// at least one byte of every set. It catches the expressions that have no literal, such as
// those that look for a quote followed by an operator.
type byteNeed struct {
	check  int
	minLen int
	sets   []byteSet
}

func (n *byteNeed) satisfied(present *byteSet) bool {
	for i := range n.sets {
		if !present.meets(&n.sets[i]) {
			return false
		}
	}
	return true
}

// maxNeedSize is the largest byte set worth testing for; a bigger one is nearly always met.
const maxNeedSize = 60

// regexNeeds derives the bytes every match of an expression must contain. The expression
// must already include the flags it is compiled with. ok is false if nothing is certain.
func regexNeeds(expr string) (minLen int, sets []byteSet, ok bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0, nil, false
	}
	minLen, sets = needs(re.Simplify(), 0)
	kept := sets[:0:0]
	for _, s := range sets {
		dup := false
		for _, k := range kept {
			dup = dup || k == s
		}
		if !dup && s.size() <= maxNeedSize && len(kept) < 6 {
			kept = append(kept, s)
		}
	}
	return minLen, kept, minLen > 0 || len(kept) > 0
}

const maxNeedDepth = 200

func needs(re *syntax.Regexp, depth int) (minLen int, sets []byteSet) {
	if depth > maxNeedDepth {
		return 0, nil
	}
	switch re.Op {
	case syntax.OpNoMatch:
		return 0, nil
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			sets = append(sets, runeBytes(r, re.Flags&syntax.FoldCase != 0))
		}
		return len(re.Rune), sets
	case syntax.OpCharClass:
		var s byteSet
		for i := 0; i+1 < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			for r := lo; r <= hi && r < 0x80; r++ {
				s.add(byte(r))
			}
			if hi >= 0x80 {
				s.addNonASCII()
			}
		}
		return 1, []byteSet{s}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1, nil
	case syntax.OpCapture, syntax.OpPlus:
		return needs(re.Sub[0], depth+1)
	case syntax.OpRepeat:
		if re.Min == 0 {
			return 0, nil
		}
		n, s := needs(re.Sub[0], depth+1)
		return n * re.Min, s
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			n, s := needs(sub, depth+1)
			minLen += n
			sets = append(sets, s...)
		}
		return minLen, sets
	case syntax.OpAlternate:
		// Every branch must contribute, so the best a set can be is the union of one set
		// from each branch. Take each branch's most selective.
		var u byteSet
		first, complete := true, true
		for _, sub := range re.Sub {
			n, s := needs(sub, depth+1)
			if first || n < minLen {
				minLen = n
			}
			first = false
			if len(s) == 0 {
				complete = false
				continue
			}
			best := 0
			for i := range s {
				if s[i].size() < s[best].size() {
					best = i
				}
			}
			u.union(&s[best])
		}
		if complete {
			sets = []byteSet{u}
		}
		return minLen, sets
	}
	return 0, nil // empty matches, assertions, *, ?
}

// addNonASCII adds every byte from 0x80 on: a rune above ASCII may arrive as a single raw
// byte or as a UTF-8 sequence, depending on how the operator reads bytes.
func (s *byteSet) addNonASCII() { s[2], s[3] = ^uint64(0), ^uint64(0) }

func runeBytes(r rune, fold bool) byteSet {
	var s byteSet
	add := func(r rune) {
		if r < 0x80 {
			s.add(byte(r))
		} else {
			s.addNonASCII()
		}
	}
	add(r)
	if fold {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			add(f)
		}
	}
	return s
}
