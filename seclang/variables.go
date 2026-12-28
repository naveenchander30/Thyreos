package seclang

import (
	"errors"
	"fmt"
	"strings"
)

// ParseVariables parses a target list such as "ARGS|!ARGS:/^x|y$/|&REQUEST_HEADERS:Host".
// Whether the collections exist is not checked. The Target of a Ctl has the same syntax.
func ParseVariables(s string) ([]Variable, error) {
	var vars []Variable
	for {
		v, rest, err := cutVariable(s)
		if err != nil {
			return nil, err
		}
		vars = append(vars, v)
		if rest == "" {
			return vars, nil
		}
		s = rest[1:] // a separator; an empty target after it is reported by the next round
	}
}

// cutVariable parses the first target of s. rest is empty or starts with a separator.
func cutVariable(s string) (v Variable, rest string, err error) {
	s = strings.TrimLeft(s, blanks)
	if s != "" {
		switch s[0] {
		case '!':
			v.Exclude = true
			s = s[1:]
		case '&':
			v.Count = true
			s = s[1:]
		}
	}
	end := strings.IndexAny(s, ":|,")
	if end < 0 {
		end = len(s)
	}
	name := strings.Trim(s[:end], blanks)
	if !isName(name) {
		return v, "", fmt.Errorf("invalid target name %s", clip(name))
	}
	v.Collection = strings.ToUpper(name)
	s = s[end:]
	if s == "" || s[0] != ':' {
		return v, s, nil
	}

	sel, regex, rest, err := cutSelector(s[1:], v.Collection == "XML")
	if err != nil {
		return v, "", fmt.Errorf("target %s: %w", v.Collection, err)
	}
	// An empty selector would mean the whole collection, which "ARGS:" hardly intends.
	if sel == "" {
		return v, "", fmt.Errorf("target %s: empty selector", v.Collection)
	}
	if v.Regex = regex; !regex && v.Collection != "XML" {
		sel = strings.ToLower(sel)
	}
	v.Selector = sel
	return v, rest, nil
}

// cutSelector parses the text after the colon: plain, /regex/, 'plain' or '/regex/'. An XPath
// expression starts with a slash too but is taken as written.
func cutSelector(s string, xpath bool) (sel string, regex bool, rest string, err error) {
	switch {
	case !xpath && strings.HasPrefix(s, "'"):
		var ok bool
		if sel, rest, ok = cutQuoted(s); !ok {
			return "", false, "", errors.New("quote in selector is never closed")
		}
		if len(sel) >= 2 && sel[0] == '/' && sel[len(sel)-1] == '/' {
			sel, regex = sel[1:len(sel)-1], true
		}
	case !xpath && strings.HasPrefix(s, "/"):
		end := regexEnd(s)
		if end < 0 {
			return "", false, "", errors.New("regular expression in selector is never closed")
		}
		sel, regex, rest = s[1:end], true, s[end+1:]
	default:
		end := strings.IndexAny(s, "|,")
		if end < 0 {
			end = len(s)
		}
		return strings.Trim(s[:end], blanks), false, s[end:], nil
	}
	rest = strings.TrimLeft(rest, blanks)
	if rest != "" && rest[0] != '|' && rest[0] != ',' {
		return "", false, "", fmt.Errorf("unexpected text after selector: %s", clip(rest))
	}
	return sel, regex, rest, nil
}

// regexEnd returns the index of the unescaped slash that closes the one at s[0], or -1.
func regexEnd(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '/':
			return i
		}
	}
	return -1
}
