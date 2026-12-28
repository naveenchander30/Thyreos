package transform

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const asciiSpaces = " \t\n\v\f\r"

var asciiSpace = func() (t [256]bool) {
	for _, c := range []byte(asciiSpaces) {
		t[c] = true
	}
	return t
}()

func trim(s string) string      { return strings.Trim(s, asciiSpaces) }
func trimLeft(s string) string  { return strings.TrimLeft(s, asciiSpaces) }
func trimRight(s string) string { return strings.TrimRight(s, asciiSpaces) }

func removeNulls(s string) string  { return strings.ReplaceAll(s, "\x00", "") }
func replaceNulls(s string) string { return strings.ReplaceAll(s, "\x00", " ") }

// spaceAt returns the size of the character at s[i:] and whether it is white space: in all
// of Unicode, or else in Latin-1 only. A lone byte 0xA0 is the no-break space of Latin-1
// text. Decoding whole characters keeps the A0 inside, say, "à" (C3 A0) intact.
func spaceAt(s string, i int, allUnicode bool) (size int, space bool) {
	if s[i] < utf8.RuneSelf {
		return 1, asciiSpace[s[i]]
	}
	c, size := utf8.DecodeRuneInString(s[i:])
	if s[i] == 0xa0 || c == 0x85 || c == 0xa0 {
		return size, true
	}
	return size, allUnicode && unicode.IsSpace(c)
}

func removeWhitespace(s string) string {
	r := rewriter{src: s}
	for i := 0; i < len(s); {
		size, space := spaceAt(s, i, true)
		if space {
			r.drop(i, i+size)
		}
		i += size
	}
	return r.result()
}

// compressWhitespace turns every run of white space into one space.
func compressWhitespace(s string) string {
	r := rewriter{src: s}
	for i := 0; i < len(s); {
		size, space := spaceAt(s, i, false)
		if !space {
			i += size
			continue
		}
		end := i + size
		for end < len(s) {
			if size, space = spaceAt(s, end, false); !space {
				break
			}
			end += size
		}
		if s[i:end] != " " {
			r.put(i, end, ' ')
		}
		i = end
	}
	return r.result()
}
