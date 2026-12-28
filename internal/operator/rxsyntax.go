package operator

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// translate rewrites an expression written for PCRE without its UTF mode, so that RE2 and
// regexp/syntax read it the same way: "." matches line feeds, \s includes the vertical tab,
// and (?i) folds only A to Z and not, say, the Kelvin sign. maxChar is the last character of
// the alphabet, as an escape.
//
// Like Coraza it leaves (?i) alone if the expression has a Unicode class, an octal escape or
// a negated POSIX class.
func translate(expr, maxChar string) string {
	t := translator{src: expr, maxChar: maxChar, keepFold: hasForeignEscape(expr)}
	return dotAll + t.run()
}

const dotAll = "(?s)"

func hasForeignEscape(expr string) bool {
	if strings.Contains(expr, "[:^") {
		return true
	}
	for i := 0; i+1 < len(expr); i++ {
		if expr[i] == '\\' {
			i++
			if c := expr[i]; c|0x20 == 'p' || c >= '0' && c <= '7' {
				return true
			}
		}
	}
	return false
}

type translator struct {
	src      string
	maxChar  string
	keepFold bool

	i     int // next byte of src
	out   strings.Builder
	fold  bool   // (?i) is on and to be written out
	outer []bool // fold outside each open group
}

func (t *translator) run() string {
	for t.i < len(t.src) {
		switch c := t.src[t.i]; c {
		case '\\':
			t.escape()
		case '[':
			t.class()
		case '(':
			t.group()
		case ')':
			if n := len(t.outer); n > 0 {
				t.fold, t.outer = t.outer[n-1], t.outer[:n-1]
			}
			t.copy(1)
		default:
			t.literal(c)
			t.i++
		}
	}
	return t.out.String()
}

// copy writes the next n bytes as they are.
func (t *translator) copy(n int) {
	end := min(t.i+n, len(t.src))
	t.out.WriteString(t.src[t.i:end])
	t.i = end
}

func (t *translator) literal(c byte) {
	if t.fold && isLetter(c) {
		t.out.Write([]byte{'[', c &^ 0x20, c | 0x20, ']'})
		return
	}
	t.out.WriteByte(c)
}

func (t *translator) escape() {
	if t.i+1 == len(t.src) {
		t.copy(1)
		return
	}
	switch t.src[t.i+1] {
	case 's':
		t.out.WriteString(`[\t-\r ]`)
		t.i += 2
	case 'S':
		t.out.WriteString(`[^\t-\r ]`)
		t.i += 2
	case 'Q':
		text, rest, closed := strings.Cut(t.src[t.i+2:], `\E`)
		for i := range len(text) {
			if c := text[i]; c < utf8.RuneSelf && !isLetter(c) {
				t.out.WriteString(regexp.QuoteMeta(text[i : i+1]))
			} else {
				t.literal(c)
			}
		}
		t.i = len(t.src) - len(rest)
		if !closed {
			t.i = len(t.src)
		}
	case 'x':
		value, n := hexEscape(t.src[t.i:])
		if n > 0 && value < utf8.RuneSelf && isLetter(byte(value)) {
			t.literal(byte(value))
			t.i += n
			return
		}
		t.copy(max(n, 2))
	default:
		t.copy(2)
	}
}

// hexEscape reads the \xHH or \x{H...} that s starts with. n is its length, 0 if malformed.
func hexEscape(s string) (value rune, n int) {
	digits := ""
	if strings.HasPrefix(s, `\x{`) {
		end := strings.IndexByte(s, '}')
		if end < 0 {
			return 0, 0
		}
		digits, n = s[3:end], end+1
	} else if len(s) >= 4 {
		digits, n = s[2:4], 4
	}
	v, err := strconv.ParseUint(digits, 16, 31)
	if err != nil {
		return 0, 0
	}
	return rune(v), n
}

// group copies the start of a group. It removes the i flag and remembers it.
func (t *translator) group() {
	rest := t.src[t.i+1:]
	t.outer = append(t.outer, t.fold)
	n := strings.IndexAny(rest, ":)")
	if t.keepFold || !strings.HasPrefix(rest, "?") || n < 0 || strings.Trim(rest[1:n], "imsU-") != "" {
		t.copy(1)
		if strings.HasPrefix(rest, "?") { // a name is not a literal
			if end := strings.IndexAny(rest, ">:)"); end >= 0 && rest[end] != ')' {
				t.copy(end + 1)
			} else {
				t.copy(1)
			}
		}
		return
	}
	on, off, _ := strings.Cut(rest[1:n], "-")
	if strings.Contains(on, "i") {
		t.fold = true
	}
	if strings.Contains(off, "i") {
		t.fold = false
	}
	flags := strings.ReplaceAll(on, "i", "")
	if off = strings.ReplaceAll(off, "i", ""); off != "" {
		flags += "-" + off
	}
	t.i += n + 2
	if rest[n] == ':' {
		t.out.WriteString("(?" + flags + ":")
		return
	}
	t.outer = t.outer[:len(t.outer)-1] // (?i) is not a group
	if flags != "" {
		t.out.WriteString("(?" + flags + ")")
	}
}

// class copies a bracket expression and adds the other case of its letters.
func (t *translator) class() {
	t.copy(1)
	if strings.HasPrefix(t.src[t.i:], "^") {
		t.copy(1)
	}
	var folded strings.Builder
	for first := true; t.i < len(t.src); first = false {
		rest := t.src[t.i:]
		if rest[0] == ']' && !first {
			break
		}
		if strings.HasPrefix(rest, "[:") {
			if end := strings.Index(rest, ":]"); end >= 0 {
				name := rest[:end+2]
				if t.fold && (name == "[:upper:]" || name == "[:lower:]") {
					name = "[:alpha:]"
				}
				t.out.WriteString(name)
				t.i += end + 2
				continue
			}
		}
		switch {
		case strings.HasPrefix(rest, `\s`):
			t.out.WriteString(`\t-\r `)
			t.i += 2
			continue
		case strings.HasPrefix(rest, `\S`):
			t.out.WriteString(`\x00-\x08\x0e-\x1f!-` + t.maxChar)
			t.i += 2
			continue
		}
		low, n := classChar(rest)
		high := low
		if low >= 0 && len(rest) > n+1 && rest[n] == '-' && rest[n+1] != ']' {
			var m int
			if high, m = classChar(rest[n+1:]); high >= 0 {
				n += 1 + m
			} else {
				high = low // a set such as \d cannot end a range: the parser will complain
			}
		}
		t.copy(n)
		if t.fold && low >= 0 {
			addOtherCase(&folded, low, high, 'a', 'z')
			addOtherCase(&folded, low, high, 'A', 'Z')
		}
	}
	t.out.WriteString(folded.String())
	if t.i < len(t.src) {
		t.copy(1)
	}
}

func addOtherCase(b *strings.Builder, low, high, first, last rune) {
	if low, high = max(low, first), min(high, last); low <= high {
		b.Write([]byte{byte(low) ^ 0x20, '-', byte(high) ^ 0x20})
	}
}

// classChar reads one member of a bracket expression and returns its length. A set such as
// \d or \pL has the value -1.
func classChar(s string) (value rune, n int) {
	if s[0] != '\\' || len(s) == 1 {
		return utf8.DecodeRuneInString(s)
	}
	switch c := s[1]; {
	case c == 'x':
		if v, n := hexEscape(s); n > 0 {
			return v, n
		}
		return -1, 2
	case c|0x20 == 'p':
		if end := strings.IndexByte(s, '}'); end > 0 && strings.HasPrefix(s[2:], "{") {
			return -1, end + 1
		}
		return -1, min(3, len(s))
	case isLetter(c), c >= '0' && c <= '9':
		if i := strings.IndexByte("abfnrtv", c); i >= 0 {
			return rune("\a\b\f\n\r\t\v"[i]), 2
		}
		return -1, 2
	case c >= utf8.RuneSelf:
		v, n := utf8.DecodeRuneInString(s[1:])
		return v, 1 + n
	default:
		return rune(c), 2
	}
}

// namesBytes reports whether an expression has a byte escape above 0x7f, such as \xff,
// \x{ff} or \377, or is not valid UTF-8 itself. An escape with more digits, such as \x{00ff},
// is a character.
func namesBytes(expr string) bool {
	if !utf8.ValidString(expr) {
		return true
	}
	for i := 0; i+1 < len(expr); i++ {
		if expr[i] != '\\' {
			continue
		}
		i++
		switch c := expr[i]; {
		case c == 'Q':
			end := strings.Index(expr[i:], `\E`)
			if end < 0 {
				return false
			}
			i += end + 1
		case c == 'x':
			value, n := hexEscape(expr[i-1:])
			if value >= 0x80 && value <= 0xff && n <= len(`\x{ff}`) {
				return true
			}
		case c >= '2' && c <= '3' && i+2 < len(expr) && isOctal(expr[i+1]) && isOctal(expr[i+2]):
			return true
		}
	}
	return false
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// rxFacts says how an expression treats non-ASCII text.
type rxFacts struct {
	// countsChars: some atom matches any character, such as "." or [^x], outside a * or +.
	// It takes one character of several bytes or one byte, which is not the same.
	countsChars bool
	// namesChars: a non-ASCII character is asked for. Bytes then make no sense, as Coraza
	// sees it.
	namesChars bool
	// mentionsNonASCII: the expression tells non-ASCII characters apart, be it only to
	// exclude one, or folds them.
	mentionsNonASCII bool
}

func inspect(re *syntax.Regexp) rxFacts {
	var f rxFacts
	f.visit(re, false)
	return f
}

func (f *rxFacts) visit(re *syntax.Regexp, looped bool) {
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		f.countsChars = f.countsChars || !looped
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		if last := re.Rune[len(re.Rune)-1]; last == unicode.MaxRune {
			f.countsChars = f.countsChars || !looped
		} else if last >= utf8.RuneSelf {
			f.namesChars = true
		}
		for i := 0; i < len(re.Rune); i += 2 {
			low, high := re.Rune[i], re.Rune[i+1]
			if low > utf8.RuneSelf || high >= utf8.RuneSelf && high != unicode.MaxRune {
				f.mentionsNonASCII = true
			}
		}
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r >= utf8.RuneSelf {
				f.namesChars, f.mentionsNonASCII = true, true
			}
			if re.Flags&syntax.FoldCase != 0 && !foldsWithinASCII(r) {
				f.mentionsNonASCII = true
			}
		}
	}
	looped = re.Op == syntax.OpStar || re.Op == syntax.OpPlus
	for _, sub := range re.Sub {
		f.visit(sub, looped)
	}
}

// foldsWithinASCII reports whether r and all its case variants are ASCII. k and s are not:
// they fold to U+212A and U+017F.
func foldsWithinASCII(r rune) bool {
	for f := unicode.SimpleFold(r); ; f = unicode.SimpleFold(f) {
		if f >= utf8.RuneSelf {
			return false
		}
		if f == r {
			return true
		}
	}
}
