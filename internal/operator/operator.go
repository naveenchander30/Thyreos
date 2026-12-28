// Package operator implements the ModSecurity rule operators (@rx, @pm, @detectSQLi, ...).
//
// Results match OWASP Coraza v3.9.0, because the Core Rule Set is tested against it.
package operator

import (
	"fmt"
	"io/fs"
	"strings"
)

// Input is one evaluation of an operator.
type Input struct {
	Value string // the transformed field value
	Arg   string // the operator's argument with %{macros} already expanded
	// Capture asks for TX.0 to TX.9. Operators that support capturing fill Captures on a
	// match and set NCaptures; others ignore it.
	Capture   bool
	Captures  [10]string
	NCaptures int
}

// capture stores s as the whole match, TX.0, if captures are wanted.
func (in *Input) capture(s string) {
	if in.Capture {
		in.Captures[0] = s
		in.NCaptures = 1
	}
}

// Operator tests a value. Negation (!@rx) is the caller's business. Implementations are
// immutable after New and safe for concurrent use.
type Operator interface {
	Match(*Input) bool
}

// Prefilterable is implemented by operators that can only match a value which contains, after
// ASCII lower-casing, at least one of a set of literals (themselves lower case, 2 bytes or
// more). ok is false when no such set can be proven. A wrong set hides attacks, so an
// operator that is unsure must return false.
type Prefilterable interface {
	Literals() (anyOf []string, ok bool)
}

// Negatable is implemented by operators that must know that their result is negated. The
// caller of a negated rule replaces the operator by Negated() and still negates its result.
//
// This concerns @rx. It tries a value with non-ASCII text twice, by characters and by bytes,
// so that neither reading hides an attack. For "!@rx", which allows what matches, the second
// try would let more values pass, so Negated leaves it out, as Coraza does.
type Negatable interface {
	Negated() Operator
}

// New returns the operator called name, without '@' or '!' and in any case, for the argument
// arg. files resolves the argument of @pmFromFile and @ipMatchFromFile and may otherwise be
// nil. If arg contains %{macros}, operators that support them read Input.Arg instead.
func New(name, arg string, files fs.FS) (Operator, error) {
	build, ok := builders[strings.ToLower(name)]
	if !ok {
		return nil, fmt.Errorf("unknown operator @%s", name)
	}
	op, err := build(arg, files)
	if err != nil {
		return nil, fmt.Errorf("@%s: %w", name, err)
	}
	return op, nil
}

type builder func(arg string, files fs.FS) (Operator, error)

var builders = map[string]builder{
	"rx":                   newRx,
	"pm":                   newPm,
	"pmfromfile":           newPmFromFile,
	"pmf":                  newPmFromFile,
	"within":               newText(within, false),
	"contains":             newText(contains, true),
	"containsword":         newContainsWord,
	"streq":                newText(func(value, arg string) bool { return value == arg }, true),
	"strmatch":             newStrmatch,
	"beginswith":           newText(strings.HasPrefix, true),
	"endswith":             newText(strings.HasSuffix, true),
	"eq":                   newNumeric(func(c int) bool { return c == 0 }),
	"ge":                   newNumeric(func(c int) bool { return c >= 0 }),
	"gt":                   newNumeric(func(c int) bool { return c > 0 }),
	"le":                   newNumeric(func(c int) bool { return c <= 0 }),
	"lt":                   newNumeric(func(c int) bool { return c < 0 }),
	"ipmatch":              newIPMatch,
	"ipmatchfromfile":      newIPMatchFromFile,
	"ipmatchf":             newIPMatchFromFile,
	"validatebyterange":    newValidateByteRange,
	"validateurlencoding":  newSimple(func(in *Input) bool { return !validURLEncoding(in.Value) }),
	"validateutf8encoding": newSimple(func(in *Input) bool { return !validUTF8(in.Value) }),
	"detectsqli":           newSimple(detectSQLi),
	"detectxss":            newSimple(detectXSS),
	"unconditionalmatch":   newSimple(func(*Input) bool { return true }),
	"nomatch":              newSimple(func(*Input) bool { return false }),
}

// simple is an operator without an argument.
type simple func(*Input) bool

func (f simple) Match(in *Input) bool { return f(in) }

func newSimple(f simple) builder {
	return func(string, fs.FS) (Operator, error) { return f, nil }
}

// hasMacro reports whether s contains a %{name} or %{name.key} to be expanded. A bounded
// repetition such as a%{2} in a regular expression is not one.
func hasMacro(s string) bool {
	for {
		_, rest, ok := strings.Cut(s, "%{")
		if !ok {
			return false
		}
		n := 0
		for n < len(rest) && isMacroChar(rest[n]) {
			n++
		}
		if n > 0 && n < len(rest) && rest[n] == '}' && isLetter(rest[0]) {
			return true
		}
		s = rest
	}
}

func isMacroChar(c byte) bool {
	return isLetter(c) || c >= '0' && c <= '9' || strings.IndexByte("[]._-", c) >= 0
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// lowerASCII is strings.ToLower for A to Z only. It keeps every other byte.
func lowerASCII(s string) string {
	for i := range len(s) {
		if s[i]-'A' < 26 {
			b := []byte(s)
			for ; i < len(b); i++ {
				if b[i]-'A' < 26 {
					b[i] |= 0x20
				}
			}
			return string(b)
		}
	}
	return s
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
