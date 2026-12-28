package fields

import (
	"io"
	"mime"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
)

// maxPartHeaders bounds the part headers of a whole body.
const maxPartHeaders = 10000

const (
	errPartEOF       = "multipart body ends before the closing boundary"
	errPartLine      = "unexpected line between multipart parts"
	errPartHeader    = "malformed multipart part header"
	errPartSpace     = "space in the name of a multipart part header"
	errPartHeaders   = "too many multipart part headers"
	errPartType      = "malformed multipart content type"
	errPartBoundary  = "multipart boundary is missing"
	errPartNotMulti  = "not a multipart body"
	strictFileLimit  = "too many files"
	strictDuplicate  = "duplicate part header"
	strictNested     = "nested multipart body"
	strictTransfer   = "part with a Content-Transfer-Encoding"
	strictBoundaries = "boundary inside of a part"
	strictQuoting    = "boundary parameter that parsers read differently"
)

type partHeader struct{ name, value string }

// partReader splits a multipart body the way Go's mime/multipart and Coraza do. The body is
// in memory, so parts are substrings.
type partReader struct {
	s      string
	i      int
	dash   string // "--boundary"
	nl     string // the line end of the first boundary line; all others must have the same
	parts  int
	closed bool // the closing boundary was reached
}

// strict records the first reason why the body is not well formed.
func (p *Parsed) strict(reason string) {
	if p.MultipartStrict == "" {
		p.MultipartStrict = reason
	}
}

// parseMultipart fills ArgsPost, Files, PartHeads and FilenameCharset. Anything that other
// multipart parsers are known to read differently sets MultipartStrict; if the reader has to
// give up, the reason is returned as well.
func parseMultipart(p *Parsed, contentType, body string, lim Limits) (truncated bool, reason string) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		p.strict(errPartType)
		return false, errPartType
	}
	if !strings.HasPrefix(mediaType, "multipart/") {
		return false, errPartNotMulti
	}
	boundary := params["boundary"]
	if boundary == "" {
		p.strict(errPartBoundary)
		return false, errPartBoundary
	}
	if ambiguousBoundary(contentType, boundary) {
		p.strict(strictQuoting)
	}
	p.strict(checkFraming(body, "--"+boundary))

	r := partReader{s: body, dash: "--" + boundary, nl: "\r\n"}
	truncated, reason = r.read(p, lim)
	switch {
	case reason != "":
		p.strict(reason)
	case !r.closed:
		p.strict(errPartEOF)
	case strings.Count(body, r.dash) > r.parts+1:
		p.strict(strictBoundaries)
	}
	return truncated, reason
}

func (r *partReader) read(p *Parsed, lim Limits) (truncated bool, reason string) {
	var heads []partHeader
	args, files := 0, 0
	addArg := func(name, value string, quotedPrintable bool) {
		if args >= lim.MaxArgs {
			truncated = true
			return
		}
		args++
		p.ArgsPost = append(p.ArgsPost, Field{name, value, FromMultipart})
		if !quotedPrintable {
			return
		}
		// Go decodes such a part, most others do not: show both.
		if v, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(value))); string(v) != value {
			p.ArgsPost = append(p.ArgsPost, Field{name, string(v), FromMultipart})
		}
	}
	for {
		more, reason := r.nextPart()
		if !more {
			return truncated, reason
		}
		var complete bool
		heads, complete, reason = r.headers(heads[:0])
		if reason != "" || !complete {
			return truncated, reason
		}
		if len(p.PartHeads)+len(heads) > maxPartHeaders {
			return truncated, errPartHeaders
		}

		disposition, transfer := "", ""
		var seen map[string]bool
		if len(heads) > 16 {
			seen = make(map[string]bool, len(heads))
		}
		for i, h := range heads {
			first := !seen[h.name]
			if seen != nil {
				seen[h.name] = true
			} else {
				for _, e := range heads[:i] {
					first = first && e.name != h.name
				}
			}
			if !first {
				p.strict(strictDuplicate)
			}
			switch h.name {
			case "Content-Disposition":
				if first {
					disposition = h.value
				}
			case "Content-Transfer-Encoding":
				if first {
					transfer = h.value
				}
				p.strict(strictTransfer)
			case "Content-Type":
				if v := strings.ToLower(h.value); strings.Contains(v, "multipart/") && strings.Contains(v, "boundary") {
					p.strict(strictNested)
				}
			}
		}
		d := parseDisposition(disposition)
		p.strict(d.strict)
		for _, h := range heads {
			p.PartHeads = append(p.PartHeads, Field{d.name, h.name + ": " + h.value, FromMultipart})
			if strings.IndexByte(h.name, ' ') >= 0 {
				reason = errPartSpace
			}
		}
		if reason != "" {
			return truncated, reason
		}
		if d.extended {
			p.FilenameCharset = append(p.FilenameCharset, Field{d.name, d.charset, FromMultipart})
		}

		content, terminated := r.content()
		p.FilesSize += len(content)
		quotedPrintable := strings.EqualFold(transfer, "quoted-printable")
		if len(d.files) == 0 {
			addArg(d.name, content, quotedPrintable)
		} else {
			if files++; files > lim.MaxFiles {
				p.strict(strictFileLimit)
			}
			for _, f := range d.files {
				p.Files = append(p.Files, Field{d.name, f, FromMultipart})
			}
			if d.alsoField {
				addArg(d.name, content, quotedPrintable)
			}
		}
		if !terminated {
			return truncated, ""
		}
	}
}

// line reads one line with its line end.
func (r *partReader) line() string {
	rest := r.s[r.i:]
	if n := strings.IndexByte(rest, '\n'); n >= 0 {
		rest = rest[:n+1]
	}
	r.i += len(rest)
	return rest
}

// nextPart moves behind the next boundary line.
func (r *partReader) nextPart() (more bool, reason string) {
	separated := false
	for {
		line := r.line()
		if rest, ok := strings.CutPrefix(line, r.dash); ok {
			end := strings.TrimLeft(rest, " \t")
			if r.parts == 0 && end == "\n" {
				r.nl = "\n"
			}
			if end == r.nl {
				r.parts++
				return true, ""
			}
			if rest, ok = strings.CutPrefix(rest, "--"); ok {
				if end := strings.TrimLeft(rest, " \t"); end == "" || end == r.nl {
					r.closed = true
					return false, ""
				}
			}
		}
		switch {
		case !strings.HasSuffix(line, "\n"):
			return false, errPartEOF
		case separated:
			return false, errPartLine
		case r.parts == 0: // text in front of the first part
		case line == r.nl:
			separated = true
		default:
			return false, errPartLine
		}
	}
}

// headers reads the header block of a part. complete is false if the body ends inside.
func (r *partReader) headers(out []partHeader) (heads []partHeader, complete bool, reason string) {
	if r.i < len(r.s) && isBlank(r.s[r.i]) {
		return out, false, errPartHeader
	}
	for {
		line, ok := r.headerLine()
		if !ok {
			return out, false, ""
		}
		if line == "" {
			return out, true, ""
		}
		if len(out) >= maxPartHeaders {
			return out, false, errPartHeaders
		}
		// Only the first line needs the colon: the folded text could not supply it.
		if strings.IndexByte(line, ':') < 0 {
			return out, false, errPartHeader
		}
		line = strings.Trim(line, " \t")
		if r.i < len(r.s) && isBlank(r.s[r.i]) {
			var folded strings.Builder
			folded.WriteString(line)
			for r.i < len(r.s) && isBlank(r.s[r.i]) {
				for r.i < len(r.s) && isBlank(r.s[r.i]) {
					r.i++
				}
				more, ok := r.headerLine()
				if !ok {
					return out, false, ""
				}
				folded.WriteByte(' ')
				folded.WriteString(strings.Trim(more, " \t"))
			}
			line = folded.String()
		}
		name, value, _ := strings.Cut(line, ":")
		if !validPartHeader(name, value) {
			return out, false, errPartHeader
		}
		out = append(out, partHeader{textproto.CanonicalMIMEHeaderKey(name), strings.TrimLeft(value, " \t")})
	}
}

// headerLine reads a line without its line end. ok is false at the end of the body.
func (r *partReader) headerLine() (line string, ok bool) {
	if r.i >= len(r.s) {
		return "", false
	}
	line = r.line()
	if l, ok := strings.CutSuffix(line, "\n"); ok {
		line = strings.TrimSuffix(l, "\r")
	}
	return line, true
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

func validPartHeader(name, value string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isHeaderToken(c) && c != ' ' {
			return false
		}
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c < ' ' && c != '\t' || c == 0x7f {
			return false
		}
	}
	return name != ""
}

func isHeaderToken(c byte) bool {
	return 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' ||
		c < 0x80 && strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// content reads the content of a part up to the line end in front of the next boundary.
// terminated is false if there is no boundary.
func (r *partReader) content() (content string, terminated bool) {
	rest := r.s[r.i:]
	// The boundary may follow the empty line of the header block at once.
	if after, ok := strings.CutPrefix(rest, r.dash); ok && endsBoundary(after) {
		return "", true
	}
	delimiter := r.nl + r.dash
	for from := 0; ; {
		n := strings.Index(rest[from:], delimiter)
		if n < 0 {
			break
		}
		from += n
		if endsBoundary(rest[from+len(delimiter):]) {
			r.i += from
			return rest[:from], true
		}
		from += len(delimiter)
	}
	r.i = len(r.s)
	// A boundary that is cut off is not content.
	if strings.HasPrefix(r.dash, rest) {
		return "", false
	}
	if n := strings.LastIndexByte(rest, delimiter[0]); n >= 0 && strings.HasPrefix(delimiter, rest[n:]) {
		rest = rest[:n]
	}
	return rest, false
}

// endsBoundary reports whether a boundary may be followed by s.
func endsBoundary(s string) bool {
	return s == "" || strings.IndexByte(" \t\r\n", s[0]) >= 0 || strings.HasPrefix(s, "--")
}
