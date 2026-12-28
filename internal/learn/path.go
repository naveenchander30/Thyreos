package learn

import (
	"strconv"
	"strings"
)

const (
	maxSegments = 16
	maxPathLen  = 1024
	maxSegment  = 128
)

// methods are the ones learned from: those an OpenAPI path item can describe.
var methods = [...]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

func methodIndex(m string) int {
	for i, s := range methods {
		if s == m {
			return i
		}
	}
	return -1
}

// segment is one part of a path template: a literal, or a parameter when lit is empty.
type segment struct{ lit string }

func (s segment) isParam() bool { return s.lit == "" }

// splitPath cuts a path into segments and replaces obvious identifiers with parameters. One
// trailing slash is ignored. Paths with empty or dot segments are refused, as are very long
// or deep ones: no template could describe what the application makes of them.
func splitPath(path string, buf []segment) ([]segment, bool) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if path == "" || path[0] != '/' || len(path) > maxPathLen {
		return nil, false
	}
	if path = path[1:]; path != "/" { // "//" has an empty segment
		path = strings.TrimSuffix(path, "/")
	}
	segs := buf[:0]
	for path != "" {
		seg, rest, more := strings.Cut(path, "/")
		if seg == "" || seg == "." || seg == ".." || len(segs) == maxSegments || more && rest == "" {
			return nil, false
		}
		if isID(seg) {
			seg = ""
		}
		segs = append(segs, segment{seg})
		path = rest
	}
	return segs, true
}

// isID recognises segments that name one object: integers, UUIDs, long hexadecimal strings
// and long random-looking base64url strings.
func isID(s string) bool {
	if digits(s) == len(s) || isUUID(s) {
		return true
	}
	if len(s) < 16 {
		return false
	}
	var digit, upper, lower, sep, other bool
	hex := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		hex = hex && isHex(b)
		switch {
		case isDigit(b):
			digit = true
		case b >= 'A' && b <= 'Z':
			upper = true
		case b >= 'a' && b <= 'z':
			lower = true
		case b == '-' || b == '_':
			sep = true
		default:
			other = true
		}
	}
	if !digit || other {
		return false
	}
	return hex || len(s) >= 20 && (upper && lower || !sep)
}

// safeLiteral reports whether a path segment may be stored and written into a rule.
func safeLiteral(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > maxSegment {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && !strings.ContainsRune("._~-@:+=!", rune(s[i])) {
			return false
		}
	}
	return true
}

// template renders segments as "/users/{id}/posts/{id2}". It is unambiguous because literals
// cannot contain braces.
func template(segs []segment) string {
	if len(segs) == 0 {
		return "/"
	}
	var b strings.Builder
	n := 0
	for _, s := range segs {
		b.WriteByte('/')
		if s.isParam() {
			n++
			b.WriteString("{" + paramName(n) + "}")
		} else {
			b.WriteString(s.lit)
		}
	}
	return b.String()
}

// paramName names the nth path parameter, counting from 1.
func paramName(n int) string {
	if n == 1 {
		return "id"
	}
	return "id" + strconv.Itoa(n)
}
