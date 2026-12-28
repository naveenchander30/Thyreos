package transform

import (
	"strings"
	"unicode/utf8"
)

// jsDecode decodes JavaScript escapes. Every escape becomes one byte: of a code point only
// the low byte is kept, as in ModSecurity.
func jsDecode(s string) string {
	i := strings.IndexByte(s, '\\')
	if i < 0 {
		return s
	}
	r := rewriter{src: s}
	for i+1 < len(s) {
		if s[i] != '\\' {
			i++
			continue
		}
		b, n := jsEscape(s, i+1)
		r.put(i, i+1+n, b)
		i += 1 + n
	}
	return r.result()
}

// jsEscape decodes the escape whose first byte after the backslash is s[i]. It returns the
// decoded byte and the length of the escape without the backslash.
func jsEscape(s string, i int) (byte, int) {
	switch c := s[i]; c {
	case 'u':
		if b, n := jsBraced(s, i+1); n > 0 {
			return b, 1 + n
		}
		hi, ok1 := hexPair(s, i+1)
		lo, ok2 := hexPair(s, i+3)
		if ok1 && ok2 {
			return foldFullWidth(hi, lo), 5
		}
	case 'x':
		if b, ok := hexPair(s, i+1); ok {
			return b, 3
		}
	case '0', '1', '2', '3':
		v, n := octal(s, i, 3)
		return byte(v), n
	case '4', '5', '6', '7':
		v, n := octal(s, i, 2) // a third digit would exceed a byte
		return byte(v), n
	case 'b':
		return '\b', 1
	case 'f':
		return '\f', 1
	case 'n':
		return '\n', 1
	case 'r':
		return '\r', 1
	case 't':
		return '\t', 1
	case 'v':
		return '\v', 1
	}
	return s[i], 1
}

// jsBraced decodes the {H...H} of a \u{H...H} escape at s[i:]. Leading zeros are free, then
// at most six digits may follow. A length of 0 means that there is no such escape.
func jsBraced(s string, i int) (byte, int) {
	if i >= len(s) || s[i] != '{' {
		return 0, 0
	}
	digits, significant := 0, 0
	code := 0
	j := i + 1
	for ; j < len(s) && hexValue[s[j]] != notHex; j++ {
		digits++
		if significant > 0 || s[j] != '0' {
			significant++
		}
		if significant <= 6 {
			code = code<<4 | int(hexValue[s[j]])
		}
	}
	if digits == 0 || significant > 6 || j == len(s) || s[j] != '}' {
		return 0, 0
	}
	b := byte(code)
	if code>>8 == 0xff {
		b = foldFullWidth(0xff, b)
	}
	return b, j + 1 - i
}

// escapeSeqDecode decodes ANSI C escapes.
func escapeSeqDecode(s string) string {
	i := strings.IndexByte(s, '\\')
	if i < 0 {
		return s
	}
	r := rewriter{src: s}
	for i+1 < len(s) {
		if s[i] != '\\' {
			i++
			continue
		}
		b, n := cEscape(s, i+1)
		r.put(i, i+1+n, b)
		i += 1 + n
	}
	return r.result()
}

// cEscape is jsEscape for ANSI C.
func cEscape(s string, i int) (byte, int) {
	switch c := s[i]; c {
	case 'a':
		return '\a', 1
	case 'b':
		return '\b', 1
	case 'f':
		return '\f', 1
	case 'n':
		return '\n', 1
	case 'r':
		return '\r', 1
	case 't':
		return '\t', 1
	case 'v':
		return '\v', 1
	case 'x', 'X':
		if b, ok := hexPair(s, i+1); ok {
			return b, 3
		}
	default:
		if isOctal(c) {
			v, n := octal(s, i, 3)
			return byte(v), n
		}
	}
	return s[i], 1
}

// cssDecode decodes CSS 2 escapes. An escaped code point becomes UTF-8.
func cssDecode(s string) string {
	i := strings.IndexByte(s, '\\')
	if i < 0 {
		return s
	}
	r := rewriter{src: s}
	for i < len(s) {
		if s[i] != '\\' {
			i++
			continue
		}
		end := i + 1
		code := rune(0)
		for end < len(s) && end < i+7 && hexValue[s[end]] != notHex {
			code = code<<4 | rune(hexValue[s[end]])
			end++
		}
		switch {
		case end > i+1:
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], cssCodePoint(code))
			// One white space after the digits only terminates the escape.
			if end < len(s) && asciiSpace[s[end]] {
				end += newlineLen(s, end)
			}
			r.putString(i, end, string(buf[:n]))
		case end == len(s):
			r.drop(i, end)
		case s[end] == '\n' || s[end] == '\f' || s[end] == '\r': // line continuation
			end += newlineLen(s, end)
			r.drop(i, end)
		default: // the character stands for itself
			r.drop(i, end)
			end++
		}
		i = end
	}
	return r.result()
}

func cssCodePoint(c rune) rune {
	switch {
	case c == 0:
		return utf8.RuneError
	case c >= 0xff01 && c <= 0xff5e: // full-width ASCII
		return c - 0xfee0
	}
	return c
}

// newlineLen returns 2 for CR LF at s[i:], else 1.
func newlineLen(s string, i int) int {
	if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
		return 2
	}
	return 1
}
