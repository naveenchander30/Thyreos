package seclang

import (
	"errors"
	"fmt"
	"strings"
)

const blanks = " \t\r\v\f"

func isBlank(c byte) bool { return strings.IndexByte(blanks, c) >= 0 }

// lineReader joins continued lines into directives and drops comments and empty lines.
type lineReader struct {
	rest string
	line int // number of the last line read
}

func newLineReader(text string) *lineReader {
	return &lineReader{rest: strings.TrimPrefix(text, "\ufeff")}
}

func (r *lineReader) readLine() (string, bool) {
	if r.rest == "" {
		return "", false
	}
	var l string
	l, r.rest, _ = strings.Cut(r.rest, "\n")
	r.line++
	return l, true
}

// next returns the next directive and the line it starts on; ok is false at the end.
//
// The indentation of a continued line is not part of the text. It counts as one blank where
// words are separated by blanks, but inside a pattern the halves are joined as written.
func (r *lineReader) next() (text string, start int, ok bool) {
	var (
		buf strings.Builder
		at  argTracker
	)
	add := func(s string) {
		buf.WriteString(s)
		at.feed(s)
	}
	for {
		raw, more := r.readLine()
		if !more {
			break
		}
		line := strings.Trim(raw, blanks)
		if line == "" {
			if buf.Len() > 0 {
				break
			}
			continue
		}
		// Within a quoted operator '#' is ordinary text, not a comment.
		if line[0] == '#' && !at.inOperator() {
			continue
		}
		if start == 0 {
			start = r.line
		}
		if n := buf.Len(); n > 0 && isBlank(raw[0]) && !isBlank(buf.String()[n-1]) && !at.inPattern(buf.String()) {
			add(" ")
		}
		body, continued := strings.CutSuffix(line, `\`)
		add(body)
		if !continued {
			break
		}
	}
	return strings.Trim(buf.String(), blanks), start, start > 0
}

// argTracker follows, over the pieces of a continued directive, which argument the text ends
// in. It sees every byte once, so joining stays linear however many lines are continued.
type argTracker struct {
	pos     int // bytes seen
	args    int // arguments started, the directive's name included
	name    []byte
	inArg   bool
	quote   byte // the open quote, or 0
	escaped bool
	opStart int // where the text of the third argument begins
}

func (t *argTracker) feed(s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		t.pos++
		switch {
		case t.quote != 0:
			switch {
			case t.escaped:
				t.escaped = false
			case c == '\\':
				t.escaped = true
			case c == t.quote:
				t.quote = 0
			}
		case isBlank(c):
			t.inArg = false
		case !t.inArg:
			t.inArg = true
			t.args++
			if c == '"' || c == '\'' {
				t.quote = c
			}
			if t.args == 3 {
				t.opStart = t.pos
			}
		}
		if t.args == 1 && t.inArg && len(t.name) <= len("secrule") {
			t.name = append(t.name, c)
		}
	}
}

// inOperator reports whether the quoted operator of a SecRule is still open.
func (t *argTracker) inOperator() bool {
	return t.quote != 0 && t.args == 3 && strings.EqualFold(string(t.name), "secrule")
}

// inPattern is inOperator for operators whose argument is not a list of words.
func (t *argTracker) inPattern(text string) bool {
	if !t.inOperator() {
		return false
	}
	op := strings.TrimPrefix(text[t.opStart:], "!")
	return len(op) < 4 || !strings.EqualFold(op[:3], "@pm") || !isBlank(op[3])
}

// splitArgs splits a directive into its name and arguments. An argument may be enclosed in
// double or single quotes. The only escape is a backslash before the enclosing quote; all
// other backslashes belong to the argument, usually a regular expression.
func splitArgs(s string) ([]string, error) {
	var args []string
	for {
		s = strings.TrimLeft(s, blanks)
		if s == "" {
			return args, nil
		}
		if s[0] != '"' && s[0] != '\'' {
			end := strings.IndexAny(s, blanks)
			if end < 0 {
				end = len(s)
			}
			args = append(args, s[:end])
			s = s[end:]
			continue
		}
		arg, rest, ok := cutQuoted(s)
		if !ok {
			return nil, fmt.Errorf("quote is never closed: %s", clip(s))
		}
		if rest != "" && !isBlank(rest[0]) {
			return nil, fmt.Errorf("unexpected text after a closing quote: %s", clip(rest))
		}
		args = append(args, arg)
		s = rest
	}
}

// cutQuoted splits s, which starts with a quote, after the matching unescaped quote and
// resolves escaped quotes in the text between them.
func cutQuoted(s string) (text, rest string, ok bool) {
	q := s[0]
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return unescapeQuote(s[1:i], q), s[i+1:], true
		}
	}
	return "", "", false
}

func unescapeQuote(s string, q byte) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			if s[i] != q {
				b.WriteByte('\\')
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// isName reports whether s is a letter followed by letters, digits and underscores.
func isName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if c >= 'a' && c <= 'z' || i > 0 && (s[i] == '_' || s[i] >= '0' && s[i] <= '9') {
			continue
		}
		return false
	}
	return s != ""
}

// clip quotes s for an error message, shortened.
func clip(s string) string {
	const limit = 60
	if len(s) > limit {
		return fmt.Sprintf("%q...", s[:limit])
	}
	return fmt.Sprintf("%q", s)
}

var errNoArgument = errors.New("argument missing")
