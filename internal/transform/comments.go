package transform

import "strings"

// replaceComments turns every /* comment */ into one space.
func replaceComments(s string) string {
	r := rewriter{src: s}
	for i := 0; ; {
		start := strings.Index(s[i:], "/*")
		if start < 0 {
			return r.result()
		}
		start += i
		i = commentEnd(s, start+2, "*/")
		r.put(start, i, ' ')
	}
}

// commentEnd returns the index after the first end marker in s[i:], or len(s) without one.
func commentEnd(s string, i int, marker string) int {
	if n := strings.Index(s[i:], marker); n >= 0 {
		return i + n + len(marker)
	}
	return len(s)
}

// removeComments removes /* */ and <!-- --> comments, and -- and # comments up to the end of
// their line. An unterminated comment becomes a space.
func removeComments(s string) string {
	r := rewriter{src: s}
	for i := 0; i < len(s); {
		var end int
		rest := s[i:]
		switch rest[0] {
		case '/', '<':
			open, marker := "/*", "*/"
			if rest[0] == '<' {
				open, marker = "<!--", "-->"
			}
			if !strings.HasPrefix(rest, open) {
				i++
				continue
			}
			n := strings.Index(rest[len(open):], marker)
			if n < 0 {
				r.put(i, len(s), ' ')
				return r.result()
			}
			end = i + len(open) + n + len(marker)
		case '-', '#':
			if rest[0] == '-' && !strings.HasPrefix(rest, "--") {
				i++
				continue
			}
			end = len(s)
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				end = i + n
			}
		default:
			i++
			continue
		}
		r.drop(i, end)
		i = end
	}
	return r.result()
}

// removeCommentsChar removes the comment markers and keeps the text between them.
func removeCommentsChar(s string) string {
	r := rewriter{src: s}
	for i := 0; i < len(s); {
		n := commentMarker(s[i:])
		if n == 0 {
			i++
			continue
		}
		r.drop(i, i+n)
		i += n
	}
	return r.result()
}

// commentMarker returns the length of the comment marker that s starts with, or 0.
func commentMarker(s string) int {
	switch s[0] {
	case '#':
		return 1
	case '/':
		if strings.HasPrefix(s, "/*") {
			return 2
		}
	case '*':
		if strings.HasPrefix(s, "*/") {
			return 2
		}
	case '<':
		if strings.HasPrefix(s, "<!--") {
			return 4
		}
	case '-':
		if strings.HasPrefix(s, "-->") {
			return 3
		}
		if strings.HasPrefix(s, "--") {
			return 2
		}
	}
	return 0
}
