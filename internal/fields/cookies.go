package fields

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// appendCookies splits a Cookie header at ';'. Nothing is decoded. Where applications are
// known to read a pair differently, every reading is added:
//
//	"x"        name "x" without value, and value "x" without name
//	"a= b"     value "b", and value " b" (Go keeps the space)
//	"a=\u00a0b" as sent, and with Unicode white space trimmed (Python)
func appendCookies(out []Field, s string) []Field {
	add := func(name, value string) {
		out = append(out, Field{name, value, FromCookie})
	}
	for s != "" {
		var pair string
		pair, s, _ = strings.Cut(s, ";")
		pair = trimControl(pair)
		name, raw, hasValue := strings.Cut(pair, "=")
		name = trimControl(name)
		value := trimControl(raw)
		if name == "" && value == "" {
			continue
		}
		add(name, value)
		if !hasValue {
			add("", name)
		}
		if strings.HasPrefix(raw, " ") && !hasControl(raw) {
			add(name, raw)
		}
		uname, uvalue := trimUnicode(name), trimUnicode(value)
		if (uname != name || uvalue != value) && (uname != "" || uvalue != "") {
			add(uname, uvalue)
			if !hasValue && uname != "" && uname != name {
				add("", uname)
			}
		}
	}
	return out
}

func isControlOrSpace(c byte) bool { return c <= ' ' || c == 0x7f }

func trimControl(s string) string {
	for s != "" && isControlOrSpace(s[0]) {
		s = s[1:]
	}
	for s != "" && isControlOrSpace(s[len(s)-1]) {
		s = s[:len(s)-1]
	}
	return s
}

// trimUnicode also trims Unicode white space, and the bytes 0x85 and 0xA0, which are white
// space to an application that reads headers as Latin-1. s is already trimmed by trimControl.
func trimUnicode(s string) string {
	if s == "" || s[0] < utf8.RuneSelf && s[len(s)-1] < utf8.RuneSelf {
		return s
	}
	for s != "" {
		r, n := utf8.DecodeRuneInString(s)
		if !trimmable(r, n, s[0]) {
			break
		}
		s = s[n:]
	}
	for s != "" {
		r, n := utf8.DecodeLastRuneInString(s)
		if !trimmable(r, n, s[len(s)-1]) {
			break
		}
		s = s[:len(s)-n]
	}
	return s
}

func trimmable(r rune, size int, b byte) bool {
	switch {
	case size > 1:
		return unicode.IsSpace(r)
	case r == utf8.RuneError:
		return b == 0x85 || b == 0xa0
	}
	return isControlOrSpace(b)
}
