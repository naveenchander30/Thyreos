package transform

import "strings"

// firstOf returns the index of the first a or b in s, or -1.
func firstOf(s string, a, b byte) int {
	i := strings.IndexByte(s, a)
	if i >= 0 {
		s = s[:i]
	}
	if j := strings.IndexByte(s, b); j >= 0 {
		return j
	}
	return i
}

func urlDecode(s string) string { return decodeURL(s, false) }

// urlDecodeUni also decodes the %uXXXX notation of Microsoft IIS.
func urlDecodeUni(s string) string { return decodeURL(s, true) }

func decodeURL(s string, iis bool) string {
	i := firstOf(s, '%', '+')
	if i < 0 {
		return s
	}
	r := rewriter{src: s}
	for i < len(s) {
		switch s[i] {
		case '+':
			r.put(i, i+1, ' ')
			i++
			continue
		case '%':
			if b, ok := hexPair(s, i+1); ok {
				r.put(i, i+3, b)
				i += 3
				continue
			}
			if iis && i+6 <= len(s) && s[i+1]|0x20 == 'u' {
				hi, ok1 := hexPair(s, i+2)
				lo, ok2 := hexPair(s, i+4)
				if ok1 && ok2 {
					r.put(i, i+6, bestFit(hi, lo))
					i += 6
					continue
				}
			}
		}
		i++
	}
	return r.result()
}

// bestFit maps the code point hi<<8|lo to one byte the way ModSecurity does with its US-ASCII
// mapping: the closest ASCII character if one is known, else the low byte.
func bestFit(hi, lo byte) byte {
	if b, ok := asciiBestFit[rune(hi)<<8|rune(lo)]; ok {
		return b
	}
	return foldFullWidth(hi, lo)
}

// foldFullWidth returns lo, or the ASCII character that the full-width form U+FF01 to U+FF5E
// stands for.
func foldFullWidth(hi, lo byte) byte {
	if hi == 0xff && lo > 0 && lo < 0x5f {
		return lo + 0x20
	}
	return lo
}

const lowerHex = "0123456789abcdef"

func urlEncode(s string) string {
	n := 0
	for i := range len(s) {
		if !urlSafe[s[i]] {
			n++
		}
	}
	if n == 0 {
		return s
	}
	out := make([]byte, 0, len(s)+2*n)
	for i := range len(s) {
		switch c := s[i]; {
		case urlSafe[c]:
			out = append(out, c)
		case c == ' ':
			out = append(out, '+')
		default:
			out = append(out, '%', lowerHex[c>>4], lowerHex[c&0xf])
		}
	}
	return stringOf(out)
}

var urlSafe = func() (t [256]bool) {
	for c := range t {
		t[c] = c == '*' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
	}
	return t
}()
