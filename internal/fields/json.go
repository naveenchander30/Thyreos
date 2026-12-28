package fields

import (
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Repeating the path in every name makes the names of a nested body larger than the body. The
// total is bounded: jsonGrowth times the body or jsonFloor, but never more than the body plus
// jsonPerArg for each allowed argument and array length.
const (
	jsonGrowth = 8
	jsonFloor  = 64 << 10
	jsonPerArg = 512
)

const (
	errJSONInvalid = "invalid JSON"
	errJSONDepth   = "max recursion reached while reading json object"
	errJSONBudget  = "flattened names and values are too large for the body"
)

// What may come next in a container.
type jsonState uint8

const (
	jsonStart jsonState = iota // first member or the end
	jsonColon                  // after a key
	jsonValue                  // after a colon
	jsonAfter                  // after a value: comma or the end
	jsonNext                   // after a comma: another member
	jsonDone                   // the outermost container is closed
)

type jsonFrame struct {
	path   int // length of the path that leads to this container
	count  int // array elements so far
	object bool
	member bool // has any member
	state  jsonState
}

// jsonReader walks the document once with an explicit stack. It reads leniently, so that
// what a tolerant backend would find is visible to rules, and separately notes in bad
// whether the text departs from the JSON grammar anywhere.
type jsonReader struct {
	s       string
	i       int
	out     []Field
	stack   []jsonFrame
	path    []byte
	names   strings.Builder // backs the names of out
	maxArgs int
	depth   int
	args    int // values stored
	lengths int // array lengths stored; they have a limit of their own
	budget  int
	bad     bool
	full    bool // a limit dropped something
}

// parseJSON flattens the document into p.ArgsPost: "json.a.0.b" for each scalar, and for each
// non-empty array its own path with the number of elements. null is an empty value; numbers
// and booleans keep their spelling. An empty container inside an object is an empty value, so
// that its name is seen. A document that is a scalar is json.0. Duplicate keys give one field
// each.
func parseJSON(p *Parsed, s string, lim Limits) (truncated bool, reason string) {
	r := jsonReader{
		s:       s,
		path:    append(make([]byte, 0, 64), "json"...),
		maxArgs: lim.MaxArgs,
		depth:   lim.MaxJSONDepth,
		budget:  min(max(len(s)*jsonGrowth, jsonFloor), len(s)+2*lim.MaxArgs*jsonPerArg),
	}
	// Nearly every comma separates two values.
	r.out = make([]Field, 0, min(strings.Count(s, ",")+strings.Count(s, "[")+1, 2*lim.MaxArgs))
	reason = r.document()
	if reason == "" && r.bad {
		reason = errJSONInvalid
	}
	p.ArgsPost = r.out
	return r.full, reason
}

func (r *jsonReader) document() string {
	for ; r.i < len(r.s) && r.s[r.i] <= ' '; r.i++ {
		r.bad = r.bad || !isJSONSpace(r.s[r.i])
	}
	if r.i == len(r.s) || !startsJSONValue(r.s[r.i]) {
		return errJSONInvalid
	}
	if c := r.s[r.i]; c != '{' && c != '[' {
		n := len(r.path)
		r.path = append(r.path, ".0"...)
		ok := r.add(r.scalar(), &r.args)
		r.path = r.path[:n]
		if !ok || !r.add("1", &r.lengths) {
			return errJSONBudget
		}
		for ; r.i < len(r.s); r.i++ {
			r.bad = r.bad || !isJSONSpace(r.s[r.i])
		}
		return ""
	}
	r.push()
	for len(r.stack) > 0 {
		if r.i >= len(r.s) {
			r.bad = r.bad || r.stack[0].state != jsonDone
			if !r.pop() {
				return errJSONBudget
			}
			continue
		}
		if reason, stop := r.member(); stop {
			return reason
		}
	}
	return ""
}

// member reads up to and including the next member of the innermost container, or its end.
func (r *jsonReader) member() (reason string, stop bool) {
	f := &r.stack[len(r.stack)-1]
	key := ""
	if f.object {
		if !r.seek(f, isQuote) {
			return r.close()
		}
		if r.i == len(r.s) {
			return "", false
		}
		r.bad = r.bad || f.state != jsonStart && f.state != jsonNext
		var closed bool
		if key, closed = r.str(); !closed {
			return "", false
		}
		f.state = jsonColon
	}
	if !r.seek(f, startsJSONValue) {
		return r.close()
	}
	if r.i == len(r.s) {
		return "", false
	}
	if f.object {
		r.bad = r.bad || f.state != jsonValue
	} else {
		r.bad = r.bad || f.state != jsonStart && f.state != jsonNext
	}
	if r.args >= r.maxArgs {
		r.full = true
		return "", true
	}
	if f.state != jsonDone {
		f.state = jsonAfter
	}
	f.member = true
	r.path = append(r.path[:f.path], '.')
	if f.object {
		r.path = append(r.path, key...)
	} else {
		r.path = strconv.AppendInt(r.path, int64(f.count), 10)
		f.count++
	}
	if c := r.s[r.i]; c == '{' || c == '[' {
		if len(r.stack) >= r.depth {
			return errJSONDepth, true
		}
		r.push()
		return "", false
	}
	if !r.add(r.scalar(), &r.args) {
		return errJSONBudget, true
	}
	return "", false
}

// seek skips to a byte that want accepts or to the end of the text. It returns false in front
// of a bracket that closes a nested container. The outermost container never ends early:
// whatever follows it is read as further members, and noted as bad.
func (r *jsonReader) seek(f *jsonFrame, want func(byte) bool) bool {
	for ; r.i < len(r.s); r.i++ {
		c := r.s[r.i]
		if want(c) {
			return true
		}
		switch c {
		case ' ', '\t', '\n', '\r':
		case ':':
			r.bad = r.bad || f.state != jsonColon
			if f.state == jsonColon {
				f.state = jsonValue
			}
		case ',':
			r.bad = r.bad || f.state != jsonAfter
			if f.state == jsonAfter {
				f.state = jsonNext
			}
		case '}', ']':
			r.bad = r.bad || f.object != (c == '}') || f.state != jsonStart && f.state != jsonAfter
			if len(r.stack) > 1 {
				return false
			}
			f.state = jsonDone
		default:
			r.bad = true
		}
	}
	return true
}

func (r *jsonReader) push() {
	r.stack = append(r.stack, jsonFrame{path: len(r.path), object: r.s[r.i] == '{'})
	r.i++
}

// close handles the closing bracket at r.i.
func (r *jsonReader) close() (string, bool) {
	r.i++
	if !r.pop() {
		return errJSONBudget, true
	}
	return "", false
}

func (r *jsonReader) pop() bool {
	f := r.stack[len(r.stack)-1]
	r.stack = r.stack[:len(r.stack)-1]
	r.path = r.path[:f.path]
	if f.count > 0 {
		if r.lengths >= r.maxArgs {
			r.full = true
		} else if !r.add(strconv.Itoa(f.count), &r.lengths) {
			return false
		}
	}
	if !f.member && len(r.stack) > 0 && r.stack[len(r.stack)-1].object {
		return r.add("", &r.args)
	}
	return true
}

// jsonFold spells the two non-ASCII letters that Go's decoder treats as ASCII ones.
var jsonFold = strings.NewReplacer("\u017f", "s", "\u212a", "k")

// add stores value under the current path, and once more under the folded path if that is
// different. It returns false when the budget is used up.
func (r *jsonReader) add(value string, counter *int) bool {
	folded := ""
	cost := len(r.path) + len(value)
	for _, c := range r.path {
		if c >= utf8.RuneSelf {
			path := string(r.path)
			if folded = jsonFold.Replace(path); folded == path {
				folded = ""
			} else {
				cost += len(folded) + len(value)
			}
			break
		}
	}
	if r.budget -= cost; r.budget < 0 {
		return false
	}
	start := r.names.Len()
	r.names.Write(r.path)
	r.out = append(r.out, Field{r.names.String()[start:], value, FromJSON})
	*counter++
	if folded != "" {
		r.out = append(r.out, Field{folded, value, FromJSON})
		*counter++
	}
	return true
}

// scalar reads the string, number or word at r.i.
func (r *jsonReader) scalar() string {
	c := r.s[r.i]
	if c == '"' {
		value, _ := r.str()
		return value
	}
	start := r.i
	r.i++
	word := c == 't' || c == 'f' || c == 'n' && (r.i == len(r.s) || r.s[r.i] == 'u')
	for ; r.i < len(r.s); r.i++ {
		c := r.s[r.i]
		if word && (c < 'a' || c > 'z') || c <= ' ' || c == ',' || c == ']' || c == '}' {
			break
		}
	}
	raw := r.s[start:r.i]
	if !word {
		r.bad = r.bad || !isJSONNumber(raw)
		return raw
	}
	r.bad = r.bad || raw != "true" && raw != "false" && raw != "null"
	if c == 'n' {
		return ""
	}
	return raw
}

// str reads the string at r.i, whose first byte is the quote. closed is false if the text
// ends before the string does; value is then what there was.
func (r *jsonReader) str() (value string, closed bool) {
	r.i++
	start := r.i
	escapes := false
	for ; r.i < len(r.s); r.i++ {
		switch c := r.s[r.i]; {
		case c == '"':
			value = r.s[start:r.i]
			r.i++
			if escapes {
				value = r.unescape(value)
			}
			return value, true
		case c == '\\':
			escapes = true
			r.i++
		case c < ' ':
			r.bad = true
		}
	}
	r.i = len(r.s)
	r.bad = true
	value = r.s[start:]
	if escapes {
		value = r.unescape(value)
	}
	return value, false
}

// unescape resolves the escapes in s. An invalid one is noted and left as it is, so that
// nothing behind it disappears.
func (r *jsonReader) unescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for s != "" {
		i := strings.IndexByte(s, '\\')
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		s = s[i:]
		if len(s) > 1 {
			if j := strings.IndexByte(`"\/bfnrt`, s[1]); j >= 0 {
				b.WriteByte("\"\\/\b\f\n\r\t"[j])
				s = s[2:]
				continue
			}
		}
		c, ok := jsonHex(s)
		if !ok {
			r.bad = true
			b.WriteByte('\\')
			s = s[1:]
			continue
		}
		s = s[6:]
		if utf16.IsSurrogate(c) {
			// A half without its other half is U+FFFD. The escape behind it stands for
			// itself: swallowing it would hide "\ud800\u003cscript>" from rules.
			low, _ := jsonHex(s)
			if c = utf16.DecodeRune(c, low); c != utf8.RuneError {
				s = s[6:]
			}
		}
		b.WriteRune(c)
	}
	return b.String()
}

// jsonHex reads the \uXXXX that s starts with.
func jsonHex(s string) (rune, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, false
	}
	var c rune
	for i := 2; i < 6; i++ {
		if !isHex(s[i]) {
			return 0, false
		}
		c = c<<4 | rune(unhex(s[i]))
	}
	return c, true
}

func isQuote(c byte) bool { return c == '"' }

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// startsJSONValue also accepts the first bytes of +1, Infinity and NaN, which some parsers
// allow.
func startsJSONValue(c byte) bool {
	switch c {
	case '{', '[', '"', '-', '+', 't', 'f', 'n', 'i', 'I', 'N':
		return true
	}
	return '0' <= c && c <= '9'
}

func isJSONNumber(s string) bool {
	digits := func() bool {
		n := 0
		for n < len(s) && '0' <= s[n] && s[n] <= '9' {
			n++
		}
		s = s[n:]
		return n > 0
	}
	s = strings.TrimPrefix(s, "-")
	if strings.HasPrefix(s, "0") {
		s = s[1:]
	} else if !digits() {
		return false
	}
	if strings.HasPrefix(s, ".") {
		s = s[1:]
		if !digits() {
			return false
		}
	}
	if s != "" && s[0]|0x20 == 'e' {
		s = s[1:]
		if s != "" && (s[0] == '+' || s[0] == '-') {
			s = s[1:]
		}
		if !digits() {
			return false
		}
	}
	return s == ""
}
