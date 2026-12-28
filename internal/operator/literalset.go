package operator

import (
	"slices"
	"strings"
)

// LiteralSet finds many literals in a text at once, ignoring the case of ASCII letters. It is
// an Aho-Corasick automaton: the time to scan does not depend on the number of literals.
//
// States are numbered breadth first, so the children of a state are neighbours and the states
// near the root, where nearly all time is spent, come first. Those have a full transition
// table. The others keep only their children and a failure link, which keeps lists of
// thousands of words small.
type LiteralSet struct {
	class [256]uint8 // of a byte; upper case has the class of lower case, 0 is "in no literal"
	shift uint       // log2 of the row length of table
	dense uint32     // states below this have a row in table
	table []uint32   // next state, with reports set if literals end there

	// starts tells which bytes can begin a literal. It is used to skip the others quickly if
	// few can, which is common for a single rule and never the case for a large set.
	starts    [256]bool
	fewStarts bool

	// Per state. The children of s are child[s] to child[s+1]-1.
	child  []uint32
	label  []uint8  // class of the byte that leads to the state
	fail   []uint32 // state of the longest proper suffix
	depth  []uint32
	ending []int32  // index in ids of the literal that is the state's text, or -1
	suffix []uint32 // nearest state on the failure path with a literal; 0 if none

	ids [][]int32 // for each distinct literal, its indexes in the caller's list
	n   int
}

const (
	reports  = 1 << 31
	maxTable = 1 << 16 // entries of the transition table
)

// NewLiteralSet prepares the literals. Empty ones are never found.
func NewLiteralSet(lits []string) *LiteralSet {
	set := &LiteralSet{n: len(lits)}
	words := set.distinct(lits)
	classes := set.classify(words)
	set.buildStates(words)
	set.link()
	set.buildTable(classes)
	set.findStarts()
	return set
}

// distinct returns the sorted distinct literals in lower case and fills ids.
func (l *LiteralSet) distinct(lits []string) []string {
	type entry struct {
		word string
		id   int32
	}
	var entries []entry
	for i, lit := range lits {
		if lit != "" {
			entries = append(entries, entry{lowerASCII(lit), int32(i)})
		}
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return strings.Compare(a.word, b.word) })
	var words []string
	for _, e := range entries {
		if n := len(words); n == 0 || words[n-1] != e.word {
			words = append(words, e.word)
			l.ids = append(l.ids, nil)
		}
		last := len(l.ids) - 1
		l.ids[last] = append(l.ids[last], e.id)
	}
	return words
}

// classify numbers the bytes that occur and returns the number of classes. There are at most
// 231: upper-case letters share, so 0 stays free.
func (l *LiteralSet) classify(words []string) int {
	next := uint8(1)
	for _, w := range words {
		for i := range len(w) {
			if l.class[w[i]] == 0 {
				l.class[w[i]] = next
				next++
			}
		}
	}
	for c := 'A'; c <= 'Z'; c++ {
		l.class[c] = l.class[c|0x20]
	}
	return int(next)
}

// buildStates creates the trie. A state stands for the range of sorted words that start with
// its text.
func (l *LiteralSet) buildStates(words []string) {
	type span struct{ from, to int }
	spans := []span{{0, len(words)}}
	l.label = append(l.label, 0)
	l.depth = append(l.depth, 0)
	for s := 0; s < len(spans); s++ {
		l.child = append(l.child, uint32(len(spans)))
		from, to, depth := spans[s].from, spans[s].to, int(l.depth[s])
		ending := int32(-1)
		if from < to && len(words[from]) == depth {
			ending = int32(from)
			from++
		}
		l.ending = append(l.ending, ending)
		for from < to {
			c := words[from][depth]
			end := from + 1
			for end < to && words[end][depth] == c {
				end++
			}
			spans = append(spans, span{from, end})
			l.label = append(l.label, l.class[c])
			l.depth = append(l.depth, uint32(depth+1))
			from = end
		}
	}
	l.child = append(l.child, uint32(len(spans)))
}

// link computes the failure and suffix links. Both lead to lower states, which are done.
func (l *LiteralSet) link() {
	n := len(l.label)
	l.fail = make([]uint32, n)
	l.suffix = make([]uint32, n)
	for s := range uint32(n) {
		for t := l.child[s]; t < l.child[s+1]; t++ {
			if s != 0 {
				l.fail[t] = l.walk(l.fail[s], l.label[t]) &^ reports
			}
			f := l.fail[t]
			l.suffix[t] = f
			if l.ending[f] < 0 {
				l.suffix[t] = l.suffix[f]
			}
		}
	}
}

func (l *LiteralSet) buildTable(classes int) {
	for 1<<l.shift < classes {
		l.shift++
	}
	l.dense = uint32(min(len(l.label), maxTable>>l.shift))
	table := make([]uint32, int(l.dense)<<l.shift)
	for s := range l.dense {
		row := table[s<<l.shift:][:1<<l.shift]
		if s > 0 {
			copy(row, table[l.fail[s]<<l.shift:])
		}
		for t := l.child[s]; t < l.child[s+1]; t++ {
			row[l.label[t]] = l.flagged(t)
		}
	}
	l.table = table
}

func (l *LiteralSet) findStarts() {
	n := 0
	for b := range l.starts {
		if c := l.class[b]; c != 0 && l.table[c] != 0 {
			l.starts[b] = true
			n++
		}
	}
	l.fewStarts = n <= 24
}

func (l *LiteralSet) flagged(s uint32) uint32 {
	if l.ending[s] >= 0 || l.suffix[s] != 0 {
		return s | reports
	}
	return s
}

// walk returns the state after s and a byte of class c without using the table for s.
func (l *LiteralSet) walk(s uint32, c uint8) uint32 {
	for {
		for t := l.child[s]; t < l.child[s+1]; t++ {
			if l.label[t] == c {
				return l.flagged(t)
			}
		}
		if s == 0 {
			return 0
		}
		if s = l.fail[s]; s < uint32(len(l.table)>>l.shift) {
			return l.table[s<<l.shift|uint32(c)]
		}
	}
}

func (l *LiteralSet) next(s uint32, b byte) uint32 {
	c := l.class[b]
	if s < l.dense {
		return l.table[s<<l.shift|uint32(c)]
	}
	return l.walk(s, c)
}

// Words returns the number of 64-bit words that a bitset for Scan needs.
func (l *LiteralSet) Words() int { return (l.n + 63) / 64 }

// Scan sets bit i (bit i%64 of found[i/64]) for every literal i that occurs in s, overlapping
// and nested ones included. It leaves the other bits alone, so one bitset can collect the
// literals of many strings. Apart from zeroing, only Scan of this set may write to found:
// literals that a found one contains are taken to be marked already.
func (l *LiteralSet) Scan(s string, found []uint64) {
	state := uint32(0)
	for i := range len(s) {
		state = l.next(state, s[i])
		if state&reports != 0 {
			state &^= reports
			l.mark(state, found)
		}
	}
}

func (l *LiteralSet) mark(s uint32, found []uint64) {
	if l.ending[s] < 0 {
		s = l.suffix[s]
	}
	for ; s != 0; s = l.suffix[s] {
		ids := l.ids[l.ending[s]]
		if found[ids[0]/64]>>(ids[0]%64)&1 != 0 {
			return
		}
		for _, id := range ids {
			found[id/64] |= 1 << (id % 64)
		}
	}
}

// Contains reports whether any literal occurs in s.
func (l *LiteralSet) Contains(s string) bool {
	state := uint32(0)
	for i := 0; i < len(s); i++ {
		if state == 0 && l.fewStarts {
			for !l.starts[s[i]] {
				if i++; i == len(s) {
					return false
				}
			}
		}
		if state = l.next(state, s[i]); state&reports != 0 {
			return true
		}
	}
	return false
}

// Find returns the leftmost occurrence of a literal in s, and the longest that starts there.
func (l *LiteralSet) Find(s string) (start, end int, ok bool) {
	state := uint32(0)
	for i := range len(s) {
		state = l.next(state, s[i])
		t := state &^ reports
		if ok && i+1-int(l.depth[t]) > start {
			break // whatever is still being matched starts later
		}
		if state&reports != 0 {
			state = t
			if l.ending[t] < 0 {
				t = l.suffix[t]
			}
			if from := i + 1 - int(l.depth[t]); !ok || from <= start {
				start, end, ok = from, i+1, true
			}
		}
	}
	return start, end, ok
}
