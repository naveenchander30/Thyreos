package fields

import (
	"encoding/xml"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	errXMLEOF      = "unexpected end of the XML document"
	errXMLTag      = "malformed XML tag"
	errXMLMarkup   = "malformed XML comment, CDATA section or declaration"
	errXMLNesting  = "XML end tag without start tag"
	errXMLChar     = "invalid character in the XML document"
	errXMLCDEnd    = "]]> outside of a CDATA section"
	errXMLRef      = "undeclared XML entity"
	errXMLDecl     = "unsupported XML declaration"
	errXMLSubset   = "DOCTYPE with an internal subset is not supported"
	errXMLDepth    = "max recursion reached while reading xml object"
	errXMLDocument = "body is not an XML document"
)

// joiner concatenates strings and copies only from the second one on.
type joiner struct {
	one string
	all []byte
	n   int
}

func (j *joiner) add(s string) {
	switch j.n++; {
	case j.n == 1:
		j.one = s
		return
	case j.n == 2:
		j.all = append(j.all, j.one...)
	}
	j.all = append(j.all, s...)
}

func (j *joiner) empty() bool { return j.one == "" && len(j.all) == 0 }

func (j *joiner) String() string {
	if j.n < 2 {
		return j.one
	}
	return string(j.all)
}

// xmlElement is an open element with the text directly inside it.
type xmlElement struct {
	space, local string
	void         bool // an HTML element without content, such as br
	text         joiner
	pieces       int  // texts that are not blank
	tight        bool // markup cut the text where there is no white space
	endsInSpace  bool
}

type xmlReader struct {
	s     string
	i     int
	texts []Field
	attrs []Field
	// respaced holds the values that contain a line break or tab as an XML 1.0 processor
	// reports them, with each replaced by a space.
	respaced []string
	limit    int
	depth    int
	full     bool

	open    []xmlElement
	node    joiner // the text node being read; CDATA and comments split it
	subset  bool
	badRef  bool // an undeclared entity; its reference stays in the text
	root    bool
	outside bool // text outside of the outermost element

	names  *xml.Decoder // checks names that are not ASCII; reads nameIn
	nameIn *strings.Reader
}

// parseXML lists the text of the document in p.XMLText and its attribute values in p.XMLAttrs.
// It reads tags as leniently as Coraza (attributes without quotes or value, HTML's elements
// without end tag), but refuses what applications read differently: undeclared entities, an
// internal DTD subset, encodings other than UTF-8. What was read before an error is kept.
//
// Each piece of text is listed trimmed. A text that is cut by comments, CDATA sections or
// child elements in the middle of a word, or that starts with a line break, is listed a second
// time as the application receives it.
func parseXML(p *Parsed, s string, lim Limits) (truncated bool, reason string) {
	x := xmlReader{s: s, limit: lim.MaxArgs, depth: lim.MaxXMLDepth}
	reason = x.document()
	for _, v := range x.respaced {
		if reason != "" && len(x.texts)+len(x.attrs) >= x.limit {
			break // the document is refused already
		}
		x.addAttr(v)
	}
	p.XMLText, p.XMLAttrs = x.texts, x.attrs
	return x.full, reason
}

func (x *xmlReader) document() string {
	for x.i < len(x.s) && !x.full {
		if reason := x.token(); reason != "" {
			return reason
		}
	}
	switch {
	case x.full:
		return ""
	case len(x.open) > 0:
		return errXMLEOF
	}
	x.endNode()
	switch {
	case x.subset:
		return errXMLSubset
	case x.badRef:
		return errXMLRef
	case !x.root || x.outside:
		return errXMLDocument
	}
	return ""
}

func (x *xmlReader) token() string {
	rest := x.s[x.i:]
	if rest[0] != '<' {
		end := strings.IndexByte(rest, '<')
		if end < 0 {
			end = len(rest)
		}
		x.i += end
		if strings.Contains(rest[:end], "]]>") {
			return errXMLCDEnd
		}
		text, reason := x.decode(rest[:end], false)
		if reason != "" {
			return reason
		}
		x.closeVoid("")
		x.text(text)
		return ""
	}
	if len(rest) < 2 {
		return errXMLEOF
	}
	switch rest[1] {
	case '/':
		return x.endTag()
	case '?':
		return x.instruction()
	case '!':
		return x.markup()
	}
	return x.startTag()
}

func (x *xmlReader) add(list *[]Field, name, value string) bool {
	if len(x.texts)+len(x.attrs) >= x.limit {
		x.full = true
		return false
	}
	*list = append(*list, Field{name, value, FromXML})
	return true
}

func (x *xmlReader) addText(v string) bool { return x.add(&x.texts, "/*", v) }
func (x *xmlReader) addAttr(v string) bool { return x.add(&x.attrs, "//@*", v) }

// text handles one piece of character data.
func (x *xmlReader) text(s string) {
	x.node.add(s)
	trimmed := strings.TrimSpace(s)
	if trimmed != "" {
		if !x.addText(trimmed) {
			return
		}
		// A byte order mark in front of the document is not text.
		if len(x.open) == 0 && trimmed != "\ufeff" {
			x.outside = true
		}
	}
	if len(x.open) == 0 {
		return
	}
	e := &x.open[len(x.open)-1]
	if s != "" {
		first, _ := utf8.DecodeRuneInString(s)
		last, _ := utf8.DecodeLastRuneInString(s)
		if !e.text.empty() && !e.endsInSpace && !unicode.IsSpace(first) {
			e.tight = true
		}
		e.endsInSpace = unicode.IsSpace(last)
	}
	e.text.add(s)
	if trimmed != "" {
		e.pieces++
	}
}

// endNode ends the current text node.
func (x *xmlReader) endNode() {
	if x.node.n == 0 {
		return
	}
	s := strings.TrimRightFunc(x.node.String(), unicode.IsSpace)
	if s != "" {
		lead := s[:len(s)-len(strings.TrimLeftFunc(s, unicode.IsSpace))]
		if (x.node.n > 1 || strings.ContainsAny(lead, "\r\n")) && !x.lastTextIs(s) {
			x.addText(s)
		}
	}
	x.node = joiner{}
}

func (x *xmlReader) lastTextIs(s string) bool {
	return len(x.texts) > 0 && x.texts[len(x.texts)-1].Value == s
}

// closeTop ends the innermost element.
func (x *xmlReader) closeTop() {
	x.endNode()
	e := &x.open[len(x.open)-1]
	if e.pieces > 1 && e.tight {
		if s := strings.TrimSpace(e.text.String()); !x.lastTextIs(s) {
			x.addText(s)
		}
	}
	*e = xmlElement{}
	x.open = x.open[:len(x.open)-1]
}

// closeVoid ends open HTML elements that have no content, such as br, in front of anything
// but their own end tag, whose name is given as end.
func (x *xmlReader) closeVoid(end string) {
	for len(x.open) > 0 {
		top := &x.open[len(x.open)-1]
		if !top.void || end != "" && strings.EqualFold(end, top.local) {
			return
		}
		x.closeTop()
	}
}

func isVoid(name string) bool {
	if len(name) > 8 {
		return false
	}
	for _, v := range xml.HTMLAutoClose {
		if strings.EqualFold(v, name) {
			return true
		}
	}
	return false
}

// closeElement ends elements up to the innermost one with this name.
func (x *xmlReader) closeElement(space, local string) string {
	for {
		x.closeVoid(local)
		if len(x.open) == 0 {
			return errXMLNesting
		}
		top := x.open[len(x.open)-1]
		if top.local == local && top.space != space {
			return errXMLNesting
		}
		x.closeTop()
		if top.local == local {
			return ""
		}
	}
}

func (x *xmlReader) endTag() string {
	x.i += 2
	space, local, ok := x.qualifiedName()
	if !ok {
		return errXMLTag
	}
	x.space()
	if x.i >= len(x.s) || x.s[x.i] != '>' {
		return errXMLTag
	}
	x.i++
	return x.closeElement(space, local)
}

func (x *xmlReader) startTag() string {
	x.i++
	space, local, ok := x.qualifiedName()
	if !ok {
		return errXMLTag
	}
	x.closeVoid("")
	x.endNode()
	x.root = true
	if len(x.open) >= x.depth {
		return errXMLDepth
	}
	x.open = append(x.open, xmlElement{space: space, local: local, void: isVoid(local)})
	for !x.full {
		x.space()
		if x.i >= len(x.s) {
			return errXMLEOF
		}
		switch x.s[x.i] {
		case '>':
			x.i++
			return ""
		case '/':
			x.i++
			if x.i >= len(x.s) || x.s[x.i] != '>' {
				return errXMLTag
			}
			x.i++
			return x.closeElement(space, local)
		}
		if reason := x.attribute(); reason != "" {
			return reason
		}
	}
	return ""
}

func (x *xmlReader) attribute() string {
	_, name, ok := x.qualifiedName()
	if !ok {
		return errXMLTag
	}
	x.space()
	if x.i >= len(x.s) {
		return errXMLEOF
	}
	if x.s[x.i] != '=' {
		x.addAttr(name) // <input checked>
		return ""
	}
	x.i++
	x.space()
	if x.i >= len(x.s) {
		return errXMLEOF
	}
	quote := x.s[x.i]
	if quote != '"' && quote != '\'' {
		start := x.i
		for x.i < len(x.s) && x.s[x.i] != '.' && x.s[x.i] < utf8.RuneSelf && isNameByte(x.s[x.i]) {
			x.i++
		}
		x.addAttr(x.s[start:x.i])
		return ""
	}
	x.i++
	end := strings.IndexByte(x.s[x.i:], quote)
	if end < 0 {
		return errXMLEOF
	}
	raw := x.s[x.i : x.i+end]
	x.i += end + 1
	if strings.IndexByte(raw, '<') >= 0 {
		return errXMLTag
	}
	value, reason := x.decode(raw, false)
	if reason != "" {
		return reason
	}
	if x.addAttr(value) && len(x.respaced) < x.limit && strings.ContainsAny(raw, "\t\r\n") {
		if v, _ := x.decode(raw, true); v != value {
			x.respaced = append(x.respaced, v)
		}
	}
	return ""
}

// instruction reads "<?target ...?>". Its content is not listed, as in Coraza.
func (x *xmlReader) instruction() string {
	x.i += 2
	target, ok := x.name()
	if !ok {
		return errXMLMarkup
	}
	x.space()
	end := strings.Index(x.s[x.i:], "?>")
	if end < 0 {
		return errXMLEOF
	}
	content := x.s[x.i : x.i+end]
	x.i += end + 2
	if target == "xml" && !validXMLDecl(content) {
		return errXMLDecl
	}
	x.closeVoid("")
	return ""
}

// markup reads what starts with "<!".
func (x *xmlReader) markup() string {
	rest := x.s[x.i+2:]
	switch {
	case strings.HasPrefix(rest, "--"):
		end := strings.Index(rest[2:], "--")
		if end < 0 || end+4 >= len(rest) {
			return errXMLEOF
		}
		if rest[end+4] != '>' {
			return errXMLMarkup
		}
		x.i += 2 + end + 5
		x.closeVoid("")
		return ""
	case strings.HasPrefix(rest, "-"):
		return errXMLMarkup
	case strings.HasPrefix(rest, "["):
		text, ok := strings.CutPrefix(rest, "[CDATA[")
		if !ok {
			return errXMLMarkup
		}
		end := strings.Index(text, "]]>")
		if end < 0 {
			return errXMLEOF
		}
		x.i += 2 + len("[CDATA[") + end + len("]]>")
		text = text[:end]
		if !validXMLChars(text) {
			return errXMLChar
		}
		x.closeVoid("")
		x.text(newlines(text, "\n"))
		return ""
	}
	end, subset := directive(rest)
	if end < 0 {
		return errXMLEOF
	}
	x.subset = x.subset || subset
	x.i += 2 + end
	x.closeVoid("")
	return ""
}

// directive finds the end of a declaration such as <!DOCTYPE ...>, which may hold quoted
// text, comments and nested declarations. subset reports a '[' outside of comments.
func directive(s string) (end int, subset bool) {
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		subset = subset || c == '['
		switch {
		case i == 0: // the decoder takes the first byte as it is
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			if depth == 0 {
				return i + 1, subset
			}
			depth--
		case c == '<':
			if !strings.HasPrefix(s[i+1:], "!--") {
				depth++
				continue
			}
			j := strings.Index(s[i+4:], "-->")
			if j < 0 {
				return -1, subset
			}
			i += 4 + j + 2
		}
	}
	return -1, subset
}

func (x *xmlReader) space() {
	for x.i < len(x.s) && isJSONSpace(x.s[x.i]) {
		x.i++
	}
}

func (x *xmlReader) qualifiedName() (space, local string, ok bool) {
	name, ok := x.name()
	if !ok || strings.Count(name, ":") > 1 {
		return "", "", false
	}
	if space, local, ok := strings.Cut(name, ":"); ok && space != "" && local != "" {
		return space, local, true
	}
	return "", name, true
}

func (x *xmlReader) name() (string, bool) {
	start, ascii := x.i, true
	for x.i < len(x.s) && isNameByte(x.s[x.i]) {
		ascii = ascii && x.s[x.i] < utf8.RuneSelf
		x.i++
	}
	name := x.s[start:x.i]
	if name == "" || x.i == len(x.s) {
		return "", false
	}
	if c := name[0]; c == '-' || c == '.' || '0' <= c && c <= '9' {
		return "", false
	}
	if !ascii {
		// The table of letters allowed in names is private to encoding/xml.
		if x.names == nil {
			x.nameIn = strings.NewReader("")
			x.names = xml.NewDecoder(x.nameIn)
		}
		x.nameIn.Reset("<?" + name + " ?>")
		t, _ := x.names.RawToken()
		if _, ok := t.(xml.ProcInst); !ok {
			return "", false
		}
	}
	return name, true
}

func isNameByte(c byte) bool {
	return 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' ||
		c == '_' || c == ':' || c == '.' || c == '-' || c >= utf8.RuneSelf
}

// decode resolves references and line ends. With respace it does what XML 1.0 says about
// attribute values: a tab or line break becomes a space, unless written as a reference.
func (x *xmlReader) decode(s string, respace bool) (value, reason string) {
	if !validXMLChars(s) {
		return "", errXMLChar
	}
	plain := func(s string) string {
		if respace {
			return strings.ReplaceAll(newlines(s, " "), "\t", " ")
		}
		return newlines(s, "\n")
	}
	i := strings.IndexByte(s, '&')
	if i < 0 {
		return plain(s), ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for ; i >= 0; i = strings.IndexByte(s, '&') {
		b.WriteString(plain(s[:i]))
		s = s[i+1:]
		n := 0
		for n < len(s) && (isNameByte(s[n]) || n == 0 && s[n] == '#') {
			n++
		}
		if n == len(s) || s[n] != ';' {
			x.badRef = true
			b.WriteByte('&')
			continue
		}
		ref := s[:n]
		s = s[n+1:]
		switch ref {
		case "lt":
			b.WriteByte('<')
		case "gt":
			b.WriteByte('>')
		case "amp":
			b.WriteByte('&')
		case "apos":
			b.WriteByte('\'')
		case "quot":
			b.WriteByte('"')
		default:
			r, literal, declared := xmlReference(ref)
			x.badRef = x.badRef || !declared
			if literal {
				b.WriteString("&" + ref + ";")
			} else if declared && !isXMLRune(r) {
				return "", errXMLChar
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteString(plain(s))
	return b.String(), ""
}

// xmlReference resolves a character reference, and HTML's entities although XML does not
// declare them. literal is set if there is nothing to resolve it to.
func xmlReference(ref string) (r rune, literal, declared bool) {
	digits, ok := strings.CutPrefix(ref, "#")
	if !ok {
		html := xml.HTMLEntity[ref]
		r, _ = utf8.DecodeRuneInString(html)
		return r, html == "", false
	}
	base := 10
	if hex, ok := strings.CutPrefix(digits, "x"); ok {
		digits, base = hex, 16
	}
	if !allDigits(digits, base) {
		return 0, true, false
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil || n > unicode.MaxRune {
		return 0, true, true
	}
	if utf8.ValidRune(rune(n)) {
		return rune(n), false, true
	}
	return utf8.RuneError, false, true // half of a surrogate pair
}

func allDigits(s string, base int) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) || base == 10 && s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// newlines replaces CR LF and CR by nl, and also LF if nl is something else.
func newlines(s, nl string) string {
	if strings.IndexByte(s, '\r') >= 0 {
		s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	}
	if nl != "\n" {
		s = strings.ReplaceAll(s, "\n", nl)
	}
	return s
}

func validXMLChars(s string) bool {
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c < ' ' && c != '\t' && c != '\n' && c != '\r' {
				return false
			}
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 || !isXMLRune(r) {
			return false
		}
		i += n
	}
	return true
}

func isXMLRune(r rune) bool {
	return r == '\t' || r == '\n' || r == '\r' || r >= ' ' && r <= 0xd7ff ||
		r >= 0xe000 && r <= 0xfffd || r >= 0x10000 && r <= unicode.MaxRune
}

// validXMLDecl checks the pseudo-attributes of <?xml ...?>. Only version 1.0 in UTF-8 is read
// here as any other XML processor would.
func validXMLDecl(s string) bool {
	const blanks = " \t\r\n"
	for {
		s = strings.TrimLeft(s, blanks)
		if s == "" {
			return true
		}
		name, rest, ok := strings.Cut(s, "=")
		name, rest = strings.TrimRight(name, blanks), strings.TrimLeft(rest, blanks)
		if !ok || strings.ContainsAny(name, blanks) || rest == "" || rest[0] != '"' && rest[0] != '\'' {
			return false
		}
		value, after, ok := strings.Cut(rest[1:], rest[:1])
		if !ok ||
			strings.HasSuffix(name, "version") && value != "1.0" ||
			strings.HasSuffix(name, "encoding") && !strings.EqualFold(value, "utf-8") {
			return false
		}
		s = after
	}
}
