package engine

import (
	"unsafe"

	"github.com/naveenchander30/thyreos/internal/transform"
)

// table holds every distinct string a transaction's rules look at, with what is already known
// about it. A value that a transformation leaves alone keeps its number, so for ordinary
// short values all pipelines end at the same entry and the work below happens once.
type table struct {
	c     *compiled
	strs  []string
	index map[string]int32 // for short strings, to find repeated values

	// maybe holds c.words words per string: bit i is set while check i might still match it.
	// It starts from the literal scan and loses bits as checks are tried and fail.
	maybe []uint64
	known []bool // maybe has been computed

	// trans[t][s] is 1 + the number of transformation t applied to string s; 0 is unknown.
	trans [][]int32

	hits []uint64 // scratch for the literal scan
}

// Strings longer than this are not looked up by content: hashing them costs more than the
// rare repetition saves.
const maxIndexed = 256

func (t *table) reset(c *compiled) {
	t.c = c
	clear(t.strs) // drop references to request data
	t.strs = t.strs[:0]
	t.maybe = t.maybe[:0]
	t.known = t.known[:0]
	if t.index == nil {
		t.index = map[string]int32{}
	}
	clear(t.index)
	if t.trans == nil {
		t.trans = make([][]int32, len(c.transforms))
		t.hits = make([]uint64, c.literals.words)
	}
	for i := range t.trans {
		t.trans[i] = t.trans[i][:0]
	}
}

func (t *table) add(s string) int32 {
	if len(s) <= maxIndexed {
		if i, ok := t.index[s]; ok {
			return i
		}
	}
	i := int32(len(t.strs))
	t.strs = append(t.strs, s)
	t.known = append(t.known, false)
	if len(s) <= maxIndexed {
		t.index[s] = i
	}
	return i
}

func (t *table) apply(id int, f transform.Func, s int32) (out int32, cost int) {
	row := t.trans[id]
	for int(s) >= len(row) {
		row = append(row, 0)
	}
	t.trans[id] = row
	if row[s] != 0 {
		return row[s] - 1, 0
	}
	in := t.strs[s]
	res := f(in)
	if same(in, res) {
		out = s
	} else {
		out = t.add(res)
	}
	row[s] = out + 1
	return out, len(in)
}

func same(a, b string) bool {
	return len(a) == len(b) && (unsafe.StringData(a) == unsafe.StringData(b) || a == b)
}

// candidates returns the checks that may match string s.
func (t *table) candidates(s int32) (bits []uint64, cost int) {
	w := t.c.words
	for len(t.maybe) < len(t.strs)*w {
		t.maybe = append(t.maybe, 0)
	}
	bits = t.maybe[int(s)*w : int(s)*w+w : int(s)*w+w]
	if t.known[s] {
		return bits, 0
	}
	t.known[s] = true
	v := t.strs[s]
	t.c.prefilter(v, bits, t.hits)
	return bits, len(v)
}
