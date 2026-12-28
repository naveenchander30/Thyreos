package operator

import (
	"errors"
	"io/fs"
	"strings"
)

var errNoArgument = errors.New("missing argument")

// text is an operator that compares the value with its argument.
type text struct {
	test   func(value, arg string) bool
	arg    string
	macro  bool // use Input.Arg instead of arg
	needle bool // a match implies that the value contains arg
}

// newText makes a builder. needle tells whether test implies that the value contains arg.
func newText(test func(value, arg string) bool, needle bool) builder {
	return func(arg string, _ fs.FS) (Operator, error) {
		if arg == "" {
			return nil, errNoArgument
		}
		return &text{test: test, arg: arg, macro: hasMacro(arg), needle: needle}, nil
	}
}

// newContainsWord accepts an empty argument, as ModSecurity does. It matches everything.
func newContainsWord(arg string, _ fs.FS) (Operator, error) {
	return &text{test: containsWord, arg: arg, macro: hasMacro(arg), needle: true}, nil
}

func newStrmatch(arg string, _ fs.FS) (Operator, error) {
	if arg == "" {
		return nil, errNoArgument
	}
	if hasMacro(arg) {
		return &text{test: contains, macro: true}, nil
	}
	return &text{test: contains, arg: decodeHexPhrase(arg), needle: true}, nil
}

func (o *text) Match(in *Input) bool {
	if o.macro {
		return o.test(in.Value, in.Arg)
	}
	return o.test(in.Value, o.arg)
}

func (o *text) Literals() ([]string, bool) {
	if o.macro || !o.needle || len(o.arg) < 2 {
		return nil, false
	}
	return []string{lowerASCII(o.arg)}, true
}

func contains(value, arg string) bool { return index(value, arg) >= 0 }
func within(value, arg string) bool   { return index(arg, value) >= 0 }

// index is strings.Index, except that a long needle cannot drive it into quadratic time.
// The standard library compares the whole needle at every hash collision, and both strings
// can come from a client.
func index(s, needle string) int {
	if len(needle) <= 64 || len(needle) > len(s) {
		return strings.Index(s, needle)
	}
	m := newMatcher(needle)
	return m.next(s)
}

// matcher finds a non-empty needle with the algorithm of Knuth, Morris and Pratt.
type matcher struct {
	needle string
	border []int32 // border[i]: length of the longest proper border of needle[:i+1]
	pos    int     // next byte of the text
	have   int32   // bytes of the needle matched before pos
}

func newMatcher(needle string) matcher {
	m := matcher{needle: needle, border: make([]int32, len(needle))}
	k := int32(0)
	for i := 1; i < len(needle); i++ {
		k = m.advance(k, needle[i])
		m.border[i] = k
	}
	return m
}

// advance returns how much of the needle is matched after k matched bytes and then c.
func (m *matcher) advance(k int32, c byte) int32 {
	for k > 0 && (int(k) == len(m.needle) || m.needle[k] != c) {
		k = m.border[k-1]
	}
	if m.needle[k] == c {
		k++
	}
	return k
}

// next returns where the next occurrence starts, overlapping ones included, or -1.
func (m *matcher) next(s string) int {
	for m.pos < len(s) {
		m.have = m.advance(m.have, s[m.pos])
		m.pos++
		if int(m.have) == len(m.needle) {
			return m.pos - len(m.needle)
		}
	}
	return -1
}

// containsWord reports whether arg occurs in value with no letter directly before or after
// it. Coraza lacks this operator; this follows ModSecurity 3, for which only the letters
// A to Z make a word longer.
func containsWord(value, arg string) bool {
	if arg == "" {
		return true
	}
	if len(arg) > len(value) {
		return false
	}
	m := newMatcher(arg)
	for i := m.next(value); i >= 0; i = m.next(value) {
		end := i + len(arg)
		if (i == 0 || !isLetter(value[i-1])) && (end == len(value) || !isLetter(value[end])) {
			return true
		}
	}
	return false
}
