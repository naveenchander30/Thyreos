package transform

import "unicode/utf8"

// utf8ToUnicode writes every non-ASCII character as %uXXXX. Overlong forms, which hide a
// character from a plain decoder, are written as the character they encode. Other invalid
// bytes stay.
func utf8ToUnicode(s string) string {
	r := rewriter{src: s}
	for i := 0; i < len(s); {
		if s[i] < utf8.RuneSelf {
			i++
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			if c, size = overlong(s[i:]); size == 0 {
				i++
				continue
			}
		}
		buf := [8]byte{'%', 'u'}
		n := 2
		for shift := 20; shift >= 0; shift -= 4 {
			if shift < 16 || c>>shift != 0 { // at least four digits
				buf[n] = lowerHex[c>>shift&0xf]
				n++
			}
		}
		r.putString(i, i+size, string(buf[:n]))
		i += size
	}
	return r.result()
}

// overlong decodes a sequence at the start of s that uses more bytes than its character
// needs. size is 0 if there is none.
func overlong(s string) (c rune, size int) {
	switch {
	case s[0] == 0xc0 || s[0] == 0xc1:
		c, size = rune(s[0]&0x1f), 2
	case s[0] == 0xe0 && len(s) > 1 && s[1] < 0xa0:
		size = 3
	case s[0] == 0xf0 && len(s) > 1 && s[1] < 0x90:
		size = 4
	}
	if size > len(s) {
		return 0, 0
	}
	for i := 1; i < size; i++ {
		if s[i]&0xc0 != 0x80 {
			return 0, 0
		}
		c = c<<6 | rune(s[i]&0x3f)
	}
	return c, size
}
