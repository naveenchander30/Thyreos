package learn

import (
	"fmt"
	"math/bits"
)

// Type is what the values of a parameter have in common.
type Type string

const (
	Integer Type = "integer"
	Number  Type = "number"
	Boolean Type = "boolean"
	UUID    Type = "uuid"
	Date    Type = "date" // a date or a date with time
	Email   Type = "email"
	Token   Type = "token" // letters, digits and "._~-"
	Text    Type = "text"
	Enum    Type = "enum"
)

// shape is the narrowest description of a single value.
type shape uint8

const (
	shapeInteger shape = iota
	shapeNumber
	shapeBoolean
	shapeUUID
	shapeDate
	shapeDateTime
	shapeEmail
	shapeToken
	shapeText
	numShapes
)

var shapeNames = [numShapes]string{"integer", "number", "boolean", "uuid", "date", "date-time",
	"email", "token", "text"}

type shapeSet uint16

func setOf(shapes ...shape) (s shapeSet) {
	for _, sh := range shapes {
		s |= 1 << sh
	}
	return s
}

func (s shapeSet) has(sh shape) bool { return s&(1<<sh) != 0 }

// valueTypes lists the types from narrow to wide with the shapes whose every value matches the
// type's pattern.
var valueTypes = []struct {
	typ    Type
	covers shapeSet
}{
	{Integer, setOf(shapeInteger)},
	{Number, setOf(shapeInteger, shapeNumber)},
	{Boolean, setOf(shapeBoolean)},
	{UUID, setOf(shapeUUID)},
	{Date, setOf(shapeDate, shapeDateTime)},
	{Email, setOf(shapeEmail)},
	{Token, setOf(shapeInteger, shapeNumber, shapeBoolean, shapeUUID, shapeDate, shapeToken)},
	{Text, 1<<numShapes - 1},
}

// narrowest returns the first type that covers all given shapes.
func narrowest(s shapeSet) (Type, shapeSet) {
	for _, t := range valueTypes {
		if s&^t.covers == 0 {
			return t.typ, t.covers
		}
	}
	return Text, 1<<numShapes - 1
}

// maxPatternLen is the largest repetition put into a pattern. Regular expression engines
// unroll counted repetitions, so longer limits get a rule of their own.
const maxPatternLen = 256

// variableLength reports whether the type's pattern does not already fix the length.
func (t Type) variableLength() bool {
	switch t {
	case Boolean, UUID, Date, Enum:
		return false
	}
	return true
}

// pattern returns an unanchored expression for a type, or "" for Text. It uses only syntax
// that RE2 and PCRE share, and no quotes. limit bounds the length; 0 means unbounded.
func (t Type) pattern(limit int) string {
	rep := "+"
	if limit > 0 && limit <= maxPatternLen {
		rep = fmt.Sprintf("{1,%d}", limit)
	}
	switch t {
	case Integer:
		return "-?[0-9]" + rep
	case Number:
		return "-?[0-9]" + rep + `(?:\.[0-9]` + rep + ")?(?:[eE]-?[0-9]{1,3})?"
	case Boolean:
		return "(?:[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee])"
	case UUID:
		return "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
	case Date:
		return "[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}" +
			`(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?`
	case Email:
		return "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]" + rep
	case Token:
		return "[A-Za-z0-9._~-]" + rep
	}
	return ""
}

// class is a group of characters that ordinary text rarely has and injected syntax often
// needs. Quotes, parentheses, ';', '&' and '$' are left out on purpose: names, prose and
// prices contain them, and the Core Rule Set judges them in context.
type class uint8

const (
	classControl class = iota // except tab, CR, LF
	classAngle
	classBackslash
	classBracket
	classPipe
	numClasses
)

var classes = [numClasses]struct{ name, set string }{
	{"control characters", `\x00-\x08\x0b\x0c\x0e-\x1f\x7f`},
	{"angle brackets", `<>`},
	{"backslashes", `\x5c`},
	{"square and curly brackets", `\x5b\x5d\x7b\x7d`},
	{"pipes and backticks", `\x7c\x60`},
}

const (
	charToken  = 1 << 7 // allowed in Token; bits below are 1<<class
	charsOther = 1 << 6
)

var charBits = func() (t [256]uint8) {
	for c := range t {
		b := byte(c)
		switch {
		case isAlnum(b), b == '.', b == '_', b == '~', b == '-':
			t[c] = charToken
		case b < 0x20 && b != '\t' && b != '\n' && b != '\r', b == 0x7f:
			t[c] = 1 << classControl
		case b == '<', b == '>':
			t[c] = 1 << classAngle
		case b == '\\':
			t[c] = 1 << classBackslash
		case b == '[', b == ']', b == '{', b == '}':
			t[c] = 1 << classBracket
		case b == '|', b == '`':
			t[c] = 1 << classPipe
		default:
			t[c] = charsOther
		}
	}
	return t
}()

// maxScan bounds the bytes looked at per value. Anything longer counts as text.
const maxScan = 4096

// classify returns the shape of a non-empty value and the classes in it, as bits 1<<class.
func classify(v string) (shape, uint8) {
	long := len(v) > maxScan
	if long {
		v = v[:maxScan]
	}
	var seen uint8
	for i := 0; i < len(v); i++ {
		seen |= charBits[v[i]]
	}
	found := seen & (1<<numClasses - 1)
	switch {
	case long || found != 0:
		return shapeText, found
	case seen&charsOther == 0:
		switch {
		case isInteger(v):
			return shapeInteger, 0
		case isNumber(v):
			return shapeNumber, 0
		case foldEqual(v, "true"), foldEqual(v, "false"):
			return shapeBoolean, 0
		case isUUID(v):
			return shapeUUID, 0
		case len(v) == 10 && isDate(v):
			return shapeDate, 0
		}
		return shapeToken, 0
	case isDateTime(v):
		return shapeDateTime, 0
	case isEmail(v):
		return shapeEmail, 0
	}
	return shapeText, 0
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
func isAlpha(b byte) bool { b |= 0x20; return b >= 'a' && b <= 'z' }
func isAlnum(b byte) bool { return isDigit(b) || isAlpha(b) }
func isHex(b byte) bool   { return isDigit(b) || b|0x20 >= 'a' && b|0x20 <= 'f' }

// digits returns how many leading bytes of s are digits.
func digits(s string) int {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

func isInteger(v string) bool {
	if v[0] == '-' {
		v = v[1:]
	}
	return v != "" && digits(v) == len(v)
}

func isNumber(v string) bool {
	if v[0] == '-' {
		v = v[1:]
	}
	n := digits(v)
	if n == 0 {
		return false
	}
	v = v[n:]
	if v != "" && v[0] == '.' {
		if n = digits(v[1:]); n == 0 {
			return false
		}
		v = v[1+n:]
	}
	if v != "" && v[0]|0x20 == 'e' {
		v = v[1:]
		if v != "" && v[0] == '-' {
			v = v[1:]
		}
		n = digits(v)
		return n >= 1 && n <= 3 && n == len(v)
	}
	return v == ""
}

// foldEqual compares ASCII letters without case; lower must be lower case. strings.EqualFold
// would also accept the letters Unicode folds to ASCII, which the patterns do not.
func foldEqual(v, lower string) bool {
	if len(v) != len(lower) {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i]|0x20 != lower[i] || !isAlpha(v[i]) {
			return false
		}
	}
	return true
}

func isUUID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if v[i] != '-' {
				return false
			}
		} else if !isHex(v[i]) {
			return false
		}
	}
	return true
}

// layout checks v against a template in which '0' stands for any digit.
func layout(v, tmpl string) bool {
	if len(v) < len(tmpl) {
		return false
	}
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '0' && !isDigit(v[i]) || tmpl[i] != '0' && v[i] != tmpl[i] {
			return false
		}
	}
	return true
}

func isDate(v string) bool { return layout(v, "0000-00-00") }

func isDateTime(v string) bool {
	if len(v) < 16 || !isDate(v) || v[10] != 'T' && v[10] != ' ' || !layout(v[11:], "00:00") {
		return false
	}
	v = v[16:]
	if layout(v, ":00") {
		v = v[3:]
		if v != "" && v[0] == '.' {
			n := digits(v[1:])
			if n < 1 || n > 9 {
				return false
			}
			v = v[1+n:]
		}
	}
	if v == "" || v == "Z" {
		return true
	}
	if v[0] != '+' && v[0] != '-' {
		return false
	}
	v = v[1:]
	return len(v) == 5 && layout(v, "00:00") || len(v) == 4 && layout(v, "0000")
}

func isEmail(v string) bool {
	at := -1
	for i := 0; i < len(v); i++ {
		switch b := v[i]; {
		case isAlnum(b), b == '.', b == '-':
		case at < 0 && (b == '_' || b == '%' || b == '+'):
		case at < 0 && b == '@':
			at = i
		default:
			return false
		}
	}
	return at >= 1 && at <= 64 && at < len(v)-1
}

// maxEnumLen bounds the values that may be remembered as text.
const maxEnumLen = 32

// isIdentifier reports whether a value may be a member of an enumeration. Numbers are left out
// because they can be account numbers or codes.
func isIdentifier(v string) bool {
	if v == "" || len(v) > maxEnumLen || !isAlpha(v[0]) {
		return false
	}
	for i := 1; i < len(v); i++ {
		if !isAlnum(v[i]) && v[i] != '_' && v[i] != '-' {
			return false
		}
	}
	return !isUUID(v)
}

// Lengths are counted in buckets with the upper bounds 1, 2, 4, ... 65536; the last bucket is
// open.
const (
	numLens = 18
	openLen = numLens - 1
)

func lenBucket(n int) int   { return min(bits.Len(uint(n-1)), openLen) }
func bucketBound(b int) int { return 1 << b }
