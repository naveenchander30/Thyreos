package fields

import (
	"bytes"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"unicode"
)

// disposition is what a part's Content-Disposition header says.
type disposition struct {
	name string // field name as Go's FormName reads it, "" if there is none
	// files holds the names under which backends may store the file: the filename* value and
	// the plain filename if they differ, and the filename with every backslash taken as an
	// escape. Empty if the part is a field.
	files     []string
	charset   string // of filename*
	extended  bool   // has a well-formed filename*
	alsoField bool   // a file here, but a field to Go
	strict    string // why parsers may disagree about this header
}

func (d *disposition) flag(reason string) {
	if d.strict == "" {
		d.strict = reason
	}
}

func parseDisposition(s string) disposition {
	if s == "" {
		return disposition{}
	}
	if d, ok := simpleDisposition(s); ok {
		return d
	}
	return fullDisposition(s)
}

// simpleDisposition reads the two forms that clients send, form-data; name="a" and
// form-data; name="a"; filename="b", as long as no value needs a second look.
func simpleDisposition(s string) (d disposition, ok bool) {
	value := func(prefix string) (string, bool) {
		rest, ok := strings.CutPrefix(s, prefix)
		if !ok {
			return "", false
		}
		v, rest, ok := strings.Cut(rest, `"`)
		s = rest
		return v, ok
	}
	// "=?" may start an RFC 2047 encoded word.
	if strings.IndexByte(s, '\\') >= 0 || strings.Contains(s, "=?") {
		return d, false
	}
	if d.name, ok = value(`form-data; name="`); !ok {
		return d, false
	}
	if s == "" {
		return d, true
	}
	file, ok := value(`; filename="`)
	if !ok || s != "" {
		return d, false
	}
	if file != "" {
		d.files = []string{file}
	}
	return d, true
}

func fullDisposition(s string) disposition {
	// multipart.Part offers the only exported way to read the name exactly as Go does.
	part := multipart.Part{Header: textproto.MIMEHeader{"Content-Disposition": {s}}}
	d := disposition{name: part.FormName()}

	kind, parsed, err := mime.ParseMediaType(s)
	if err != nil {
		d.flag("malformed Content-Disposition")
		return d
	}
	ps := splitParams(s)
	if len(ps) > maxParams {
		d.flag("too many parameters in Content-Disposition")
	}
	d.checkSpelling(s, kind, ps)

	plain, _ := ps.get("filename")
	quotedPairs := unquoteAll(plain)
	plain = unquote(plain)
	first, second := parsed["filename"], ""
	isFile := plain != ""

	ext, hasExt := ps.get("filename*")
	continued := ps.continuesFilename()
	if continued {
		// filename*0=...: only some parsers put the pieces together.
		d.flag("filename in pieces")
	}
	if hasExt {
		if v := unquote(ext); v != ext {
			d.flag("quoted filename*")
			ext = v
		}
		charset, rest, ok1 := strings.Cut(ext, "'")
		_, value, ok2 := strings.Cut(rest, "'")
		if !ok1 || !ok2 {
			d.flag("malformed filename*")
		} else {
			first = percentDecode(value)
			if len(value)-len(first) != 2*strings.Count(value, "%") {
				d.flag("malformed escape in filename*")
			}
			if outsideCharset(charset, first) {
				d.flag("filename* has bytes outside of its charset")
			}
			d.charset, d.extended = charset, true
			second = plain
			if first == "" && isFile {
				d.flag("empty filename*")
				d.alsoField = strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii")
			}
		}
		if !isFile {
			d.flag("filename* without filename")
		}
	} else if continued && isFile {
		first, second = plain, first
		d.alsoField = second == ""
	}
	if !isFile {
		return d
	}
	for _, name := range []string{first, second, quotedPairs} {
		if name != "" && !contains(d.files, name) {
			d.files = append(d.files, name)
		}
	}
	return d
}

// checkSpelling flags spellings that change the meaning of the header for some parsers.
func (d *disposition) checkSpelling(s, kind string, ps params) {
	if closedByEscapedBackslash(s) {
		d.flag("backslash before a closing quote")
	}
	if kind != "form-data" {
		d.flag("part is not form-data")
	}
	if _, rest, ok := strings.Cut(strings.ReplaceAll(s, `\`, ""), "=?"); ok && strings.Contains(rest, "?=") {
		d.flag("encoded word in Content-Disposition")
	}
	_, hasFile := ps.get("filename")
	for i, p := range ps {
		quoted := strings.HasPrefix(strings.TrimSpace(p.value), `"`)
		quotes := 0
		if !quoted {
			quotes = strings.Count(p.value, "'")
		}
		key := strings.ToLower(strings.TrimSpace(p.key))
		if quotes <= 2 && strings.HasPrefix(key, "filename") && strings.HasSuffix(key, "*") {
			quotes = 0 // charset'language'value
		}
		if quotes > 0 || strings.IndexByte(p.key, '\'') >= 0 {
			d.flag("single quote in Content-Disposition")
		}
		if p.assigned {
			switch strings.TrimLeft(p.key, " \t") {
			case "name", "filename", "filename*":
			default:
				d.flag("unexpected parameter in Content-Disposition")
			}
			if strings.TrimFunc(p.key, unicode.IsSpace) == "name" && p.value != strings.TrimLeftFunc(p.value, unicode.IsSpace) {
				d.flag("space in front of the part name")
			}
		}
		if i > 0 && hasFile {
			key, spaced := strings.CutPrefix(p.key, " ")
			if !p.assigned || !spaced || key != strings.TrimSpace(key) || p.value != strings.TrimSpace(p.value) {
				d.flag("unusual spacing in Content-Disposition")
			}
		}
	}
	for _, key := range [...]string{"name", "filename", "filename*"} {
		v, ok := ps.get(key)
		switch quoted := strings.HasPrefix(v, `"`); {
		case !ok:
		case !quoted && strings.ContainsAny(v, "{}*"):
			d.flag("special character in an unquoted parameter")
		case quoted && key == "name" && strings.IndexByte(v, '\\') >= 0:
			d.flag("backslash in the part name")
		}
	}
}

// param is one "key=value" of a header, untrimmed. assigned is false without '='.
type param struct {
	key, value string
	assigned   bool
}

type params []param

// maxParams bounds how many parameters are looked at; what follows only counts as flagged.
const maxParams = 1000

// splitParams splits a header at each ';' outside of a quoted string. The first element is
// the media type or disposition.
func splitParams(s string) params {
	var ps params
	quoted, start := false, 0
	add := func(seg string) {
		k, v, ok := strings.Cut(seg, "=")
		ps = append(ps, param{k, v, ok})
	}
	for i := 0; i < len(s) && len(ps) < maxParams; i++ {
		switch c := s[i]; {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			add(s[start:i])
			start = i + 1
		}
	}
	add(s[start:])
	return ps
}

// get returns the trimmed value of the first parameter with this name.
func (ps params) get(key string) (string, bool) {
	for _, p := range ps {
		if p.assigned && strings.EqualFold(strings.TrimSpace(p.key), key) {
			return strings.TrimSpace(p.value), true
		}
	}
	return "", false
}

// continuesFilename reports an RFC 2231 piece of filename, such as filename*0 or filename*1*.
func (ps params) continuesFilename() bool {
	for _, p := range ps {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.key), "*"))
		if digits, ok := strings.CutPrefix(key, "filename*"); ok && p.assigned && allDigits(digits, 10) {
			return true
		}
	}
	return false
}

func isQuoted(s string) bool {
	return len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"'
}

// unquote takes a quoted string apart. Only \" and \\ are escapes, because clients send
// Windows paths as they are.
func unquote(s string) string {
	if !isQuoted(s) {
		return s
	}
	return dropBackslashes(s[1:len(s)-1], func(next byte) bool { return next == '"' || next == '\\' })
}

// unquoteAll is unquote with a backslash escaping any character, as RFC 9110 has it. It
// returns "" if s is not quoted or has no backslash.
func unquoteAll(s string) string {
	if !isQuoted(s) || strings.IndexByte(s, '\\') < 0 {
		return ""
	}
	return dropBackslashes(s[1:len(s)-1], func(byte) bool { return true })
}

func dropBackslashes(s string, escapes func(next byte) bool) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && escapes(s[i+1]) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// closedByEscapedBackslash reports a quoted string that ends in \\". Some parsers take the
// quote for an escaped one and read on.
func closedByEscapedBackslash(s string) bool {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && quoted:
			i++
		case s[i] == '"':
			if quoted && s[i-1] == '\\' {
				return true
			}
			quoted = !quoted
		}
	}
	return false
}

func outsideCharset(charset, s string) bool {
	last := byte(0xff)
	switch strings.ToLower(charset) {
	case "us-ascii":
	case "iso-8859-1":
		last = 0x9f // C1 controls: read as windows-1252 by many
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 && s[i] <= last {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// ambiguousBoundary reports whether parsers may take another boundary than the one that
// RFC 2045 gives from a multipart Content-Type.
func ambiguousBoundary(contentType, boundary string) bool {
	if closedByEscapedBackslash(contentType) {
		return true
	}
	ps := splitParams(contentType)
	if len(ps) > maxParams {
		return true
	}
	for _, p := range ps {
		if p.assigned && hasPrefixFold(strings.TrimSpace(p.key), "boundary*") {
			return true
		}
	}
	if raw, ok := ps.get("boundary"); ok && !strings.HasPrefix(raw, `"`) {
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if !('a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '_' || c == '-' || c == '.') {
				return true
			}
		}
	}
	return searchBoundary(contentType) != boundary
}

// searchBoundary finds the boundary like PHP: by looking for the word anywhere in the header.
func searchBoundary(s string) string {
	const word = "boundary"
	i := strings.Index(s, word)
	if i < 0 {
		// Not strings.ToLower: it can change the length.
		lower := []byte(s)
		for j, c := range lower {
			if 'A' <= c && c <= 'Z' {
				lower[j] = c + 'a' - 'A'
			}
		}
		i = bytes.Index(lower, []byte(word))
	}
	if i < 0 {
		return ""
	}
	_, value, ok := strings.Cut(s[i+len(word):], "=")
	if !ok {
		return ""
	}
	if v, ok := strings.CutPrefix(value, `"`); ok {
		v, _, ok = strings.Cut(v, `"`)
		if !ok {
			return ""
		}
		return v
	}
	if i := strings.IndexAny(value, ",;"); i >= 0 {
		value = value[:i]
	}
	return strings.TrimRight(value, " \t")
}
