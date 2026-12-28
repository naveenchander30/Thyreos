package transform

import (
	"html"
	"strings"
	"unicode/utf8"
)

// maxEntityName is longer than the longest name in the HTML standard (33 with its
// semicolon). Only a short prefix of a longer run of letters can be an entity.
const maxEntityName = 40

func htmlEntityDecode(s string) string {
	i := strings.IndexByte(s, '&')
	if i < 0 {
		return s
	}
	r := rewriter{src: s}
	for i < len(s) {
		end := i + 1
		if end < len(s) && s[end] == '#' {
			var c rune
			if c, end = numericEntity(s, end+1); end > 0 {
				var buf [utf8.UTFMax]byte
				n := utf8.EncodeRune(buf[:], c)
				r.putString(i, end, string(buf[:n]))
			} else {
				end = i + 1
			}
		} else {
			for end < len(s) && end-i <= maxEntityName && isAlnum(s[end]) {
				end++
			}
			if end < len(s) && s[end] == ';' {
				end++
			}
			if end > i+2 {
				if text := namedEntity(s[i:end]); text != s[i:end] {
					r.putString(i, end, text)
				}
			}
		}
		next := strings.IndexByte(s[end:], '&')
		if next < 0 {
			break
		}
		i = end + next
	}
	return r.result()
}

// namedEntity decodes s, which is "&", a name and usually ";". The standard library leaves
// out the two entities whose text is longer than their name.
func namedEntity(s string) string {
	switch s {
	case "&nGt;":
		return "\u226b\u20d2"
	case "&nLt;":
		return "\u226a\u20d2"
	}
	if s[len(s)-1] != ';' && !startsWithLegacyEntity(s[1:]) {
		return s // no allocation for the "&name=" of a query string
	}
	return html.UnescapeString(s)
}

// startsWithLegacyEntity reports whether s starts with an entity that HTML accepts without a
// semicolon.
func startsWithLegacyEntity(s string) bool {
	for n := 2; n <= min(len(s), 6); n++ {
		if legacyEntities[s[:n]] {
			return true
		}
	}
	return false
}

var legacyEntities = func() map[string]bool {
	m := make(map[string]bool)
	for name := range strings.FieldsSeq(`
		AElig AMP Aacute Acirc Agrave Aring Atilde Auml COPY Ccedil ETH Eacute Ecirc Egrave Euml
		GT Iacute Icirc Igrave Iuml LT Ntilde Oacute Ocirc Ograve Oslash Otilde Ouml QUOT REG
		THORN Uacute Ucirc Ugrave Uuml Yacute aacute acirc acute aelig agrave amp aring atilde
		auml brvbar ccedil cedil cent copy curren deg divide eacute ecirc egrave eth euml frac12
		frac14 frac34 gt iacute icirc iexcl igrave iquest iuml laquo lt macr micro middot nbsp
		not ntilde oacute ocirc ograve ordf ordm oslash otilde ouml para plusmn pound quot raquo
		reg sect shy sup1 sup2 sup3 szlig thorn times uacute ucirc ugrave uml uuml yacute yen
		yuml`) {
		m[name] = true
	}
	return m
}()

// numericEntity decodes the reference whose text after "&#" starts at s[i]. The standard
// library lets large numbers overflow, so this does not use it. end is 0 without digits.
func numericEntity(s string, i int) (c rune, end int) {
	base := rune(10)
	if i < len(s) && s[i]|0x20 == 'x' {
		base = 16
		i++
	}
	start := i
	for ; i < len(s); i++ {
		d := rune(hexValue[s[i]])
		if d >= base {
			break
		}
		if c <= utf8.MaxRune {
			c = c*base + d
		}
	}
	if i == start {
		return 0, 0
	}
	if i < len(s) && s[i] == ';' {
		i++
	}
	switch {
	case c >= 0x80 && c <= 0x9f:
		c = windows1252[c-0x80]
	case c == 0 || !utf8.ValidRune(c):
		c = utf8.RuneError
	}
	return c, i
}

// windows1252 is what browsers read the C1 control references &#128; to &#159; as.
var windows1252 = [32]rune{
	0x20ac, 0x81, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
	0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8d, 0x017d, 0x8f,
	0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
	0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x9d, 0x017e, 0x0178,
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z'
}
