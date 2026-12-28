package apiaware

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type tokenKind uint8

const (
	tEOF tokenKind = iota
	tName
	tNumber
	tString
	tPunct // text is the punctuator
)

type token struct {
	kind tokenKind
	text string // decoded for strings
	raw  string // strings only: set if decoding was not exact, and must be shown too
}

var (
	errSyntax    = errors.New("not a GraphQL document")
	errBOM       = errors.New("byte order mark")
	errTokens    = errors.New("too many tokens")
	errNesting   = errors.New("nested too deeply")
	errManyParts = errors.New("too many values")
)

// lexer splits a document into the tokens of the October 2021 GraphQL specification.
type lexer struct {
	src      string
	pos      int
	tokens   int // tokens left before errTokens
	comments strings.Builder
}

func (l *lexer) next() (token, error) {
	if err := l.skipIgnored(); err != nil {
		return token{}, err
	}
	if l.pos >= len(l.src) {
		return token{}, nil
	}
	if l.tokens--; l.tokens < 0 {
		return token{}, errTokens
	}
	start := l.pos
	c := l.src[start]
	switch {
	case isNameStart(c):
		for l.pos < len(l.src) && (isNameStart(l.src[l.pos]) || isDigit(l.src[l.pos])) {
			l.pos++
		}
		return token{kind: tName, text: l.src[start:l.pos]}, nil
	case c == '-' || isDigit(c):
		end := scanNumber(l.src, start)
		if end == start || end < len(l.src) && (isNameStart(l.src[end]) || isDigit(l.src[end]) || l.src[end] == '.') {
			return token{}, errSyntax
		}
		l.pos = end
		return token{kind: tNumber, text: l.src[start:end]}, nil
	case c == '"':
		if strings.HasPrefix(l.src[start:], `"""`) {
			return l.blockString()
		}
		return l.quotedString()
	case c == '.':
		if !strings.HasPrefix(l.src[start:], "...") {
			return token{}, errSyntax
		}
		l.pos += 3
		return token{kind: tPunct, text: "..."}, nil
	case strings.IndexByte("!$():=@[]{}", c) >= 0:
		l.pos++
		return token{kind: tPunct, text: l.src[start:l.pos]}, nil
	case strings.HasPrefix(l.src[start:], "\ufeff"):
		return token{}, errBOM
	}
	return token{}, errSyntax
}

// skipIgnored passes white space and commas, and collects comments.
func (l *lexer) skipIgnored() error {
	for l.pos < len(l.src) {
		switch l.src[l.pos] {
		case ' ', '\t', '\n', '\r', ',':
			l.pos++
		case '#':
			start := l.pos + 1
			end := len(l.src)
			if i := strings.IndexAny(l.src[start:], "\r\n"); i >= 0 {
				end = start + i
			}
			text := l.src[start:end]
			for i := range len(text) {
				if isControl(text[i]) {
					return errSyntax
				}
			}
			if strings.Trim(text, " \t#") != "" {
				if l.comments.Len() > 0 {
					l.comments.WriteByte('\n')
				}
				l.comments.WriteString(text)
			}
			l.pos = end
		default:
			return nil
		}
	}
	return nil
}

func (l *lexer) quotedString() (token, error) {
	start := l.pos + 1
	i := start
	var b strings.Builder
	exact := true
	copied := start
	for i < len(l.src) {
		switch c := l.src[i]; {
		case c == '"':
			l.pos = i + 1
			t := token{kind: tString, text: l.src[start:i]}
			if copied > start {
				b.WriteString(l.src[copied:i])
				t.text = b.String()
			}
			if !exact {
				t.raw = l.src[start:i]
			}
			return t, nil
		case c == '\n' || c == '\r' || isControl(c):
			return token{}, errSyntax
		case c == '\\':
			b.WriteString(l.src[copied:i])
			r, n := unescape(l.src[i:])
			if n == 0 {
				return token{}, errSyntax
			}
			if r == utf8.RuneError {
				exact = false
			}
			b.WriteRune(r)
			i += n
			copied = i
		default:
			i++
		}
	}
	return token{}, errSyntax
}

// unescape decodes the escape at the start of s and returns its length, 0 if it is invalid.
// A lone surrogate becomes U+FFFD. The form \u{...} is newer than the 2021 specification;
// servers that do not know it reject the document, so reading it hides nothing.
func unescape(s string) (rune, int) {
	if len(s) < 2 {
		return 0, 0
	}
	switch s[1] {
	case '"', '\\', '/':
		return rune(s[1]), 2
	case 'b':
		return '\b', 2
	case 'f':
		return '\f', 2
	case 'n':
		return '\n', 2
	case 'r':
		return '\r', 2
	case 't':
		return '\t', 2
	case 'u':
		if len(s) > 2 && s[2] == '{' {
			end := strings.IndexByte(s[:min(len(s), 32)], '}')
			if end < 0 {
				return 0, 0
			}
			r, ok := hexRune(s[3:end])
			if !ok || !utf8.ValidRune(r) {
				return 0, 0
			}
			return r, end + 1
		}
		if len(s) < 6 {
			return 0, 0
		}
		r, ok := hexRune(s[2:6])
		if !ok {
			return 0, 0
		}
		if utf16.IsSurrogate(r) {
			if len(s) >= 12 && s[6] == '\\' && s[7] == 'u' {
				if low, ok := hexRune(s[8:12]); ok {
					if pair := utf16.DecodeRune(r, low); pair != utf8.RuneError {
						return pair, 12
					}
				}
			}
			return utf8.RuneError, 6
		}
		return r, 6
	}
	return 0, 0
}

func hexRune(s string) (rune, bool) {
	for i := range len(s) {
		if c := s[i] | 0x20; !isDigit(s[i]) && (c < 'a' || c > 'f') {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 16, 31)
	return rune(n), err == nil
}

func (l *lexer) blockString() (token, error) {
	start := l.pos + 3
	for i := start; i < len(l.src); {
		switch c := l.src[i]; {
		case c == '"' && strings.HasPrefix(l.src[i:], `"""`):
			l.pos = i + 3
			return token{kind: tString, text: blockValue(l.src[start:i])}, nil
		case c == '\\' && strings.HasPrefix(l.src[i:], `\"""`):
			i += 4
		case isControl(c):
			return token{}, errSyntax
		default:
			i++
		}
	}
	return token{}, errSyntax
}

// blockValue is BlockStringValue of the specification: common indentation and blank first
// and last lines are dropped.
func blockValue(raw string) string {
	raw = strings.ReplaceAll(raw, `\"""`, `"""`)
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	indentOf := func(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }
	common := -1
	for _, line := range lines[1:] {
		if in := indentOf(line); in < len(line) && (common < 0 || in < common) {
			common = in
		}
	}
	for i := 1; i < len(lines) && common > 0; i++ {
		lines[i] = lines[i][min(common, len(lines[i])):]
	}
	for len(lines) > 0 && indentOf(lines[0]) == len(lines[0]) {
		lines = lines[1:]
	}
	for len(lines) > 0 && indentOf(lines[len(lines)-1]) == len(lines[len(lines)-1]) {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

func isNameStart(c byte) bool {
	return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// isControl reports the characters that may appear nowhere in a document.
func isControl(c byte) bool {
	return c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f
}
