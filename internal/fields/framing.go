package fields

import "strings"

// maxFramingLine is the length, line end included, from which some parsers cut a boundary or
// part header line.
const maxFramingLine = 4096

// framing follows the lines of a multipart body and looks for structure that parsers are known
// to read differently. It is deliberately looser than partReader about what may be a boundary.
type framing struct {
	dash   string
	reason string

	headers bool // in a header block, opened by any line that starts with the boundary
	folding bool // in a header block, opened by an exact boundary line
	started bool // seen the first boundary line
	closed  bool // seen the closing one
	crlf    bool // the first boundary line ends in CR LF
	afterLF bool // the previous line ended in a bare LF
	region  framingRegion
	sawCRLF bool // any line ending in CR LF
	sawBare bool // a boundary or header line ending in a bare LF
}

// framingRegion is where the line end check believes to be.
type framingRegion uint8

const (
	inPreamble framingRegion = iota
	inPartHeaders
	inContent
	inEpilogue
)

// checkFraming returns why the framing of body is ambiguous, or "".
func checkFraming(body, dash string) string {
	f := framing{dash: dash}
	for i := 0; i < len(body); {
		if f.started && !f.closed && !f.headers && !f.folding && f.region == inContent {
			i = f.skipContent(body, i)
			if i == len(body) {
				break
			}
		}
		n := strings.IndexByte(body[i:], '\n')
		if n < 0 {
			f.line(body[i:], false)
			break
		}
		f.line(body[i:i+n], true)
		i += n + 1
	}
	switch {
	case f.reason != "":
	case f.sawBare && f.sawCRLF:
		f.reason = "mixed line ends"
	case !f.closed:
		f.reason = errPartEOF
	}
	return f.reason
}

// skipContent moves from the line at i to the next line that contains the boundary. Lines of
// content without it matter only through their line ends.
func (f *framing) skipContent(body string, i int) int {
	end := len(body)
	if n := strings.Index(body[i:], f.dash); n >= 0 {
		end = i + strings.LastIndexByte(body[i:i+n], '\n') + 1
	}
	if skipped := body[i:end]; skipped != "" {
		f.sawCRLF = f.sawCRLF || strings.Contains(skipped, "\r\n")
		f.afterLF = strings.HasSuffix(skipped, "\n") && !strings.HasSuffix(skipped, "\r\n")
	}
	return end
}

func (f *framing) flag(reason string) {
	if f.reason == "" {
		f.reason = reason
	}
}

// line handles one line, given without its LF.
func (f *framing) line(s string, terminated bool) {
	text, cr := strings.CutSuffix(s, "\r")
	hasDash := strings.HasPrefix(s, f.dash)

	size := len(s)
	if terminated {
		size++
	}
	if size >= maxFramingLine && (f.headers || hasDash) {
		f.flag("boundary or part header line is too long")
	}
	if f.headers && text == "" {
		f.headers = false
	} else if hasDash {
		f.headers = true
	}

	f.order(text, cr, terminated)
	if !terminated {
		return
	}
	f.lineEnd(s, cr)
	if f.folding {
		if text == "" {
			f.folding = false
		} else if isBlank(text[0]) {
			f.flag("folded part header")
		}
	} else if hasDash && strings.Trim(text[len(f.dash):], " \t") == "" {
		f.folding = true
	}
}

// order checks the sequence of boundary lines and the text around them.
func (f *framing) order(text string, cr, terminated bool) {
	afterLF := f.afterLF
	f.afterLF = terminated && !cr

	rest, delimiter := strings.CutPrefix(text, f.dash)
	closing := false
	if delimiter {
		if rest, closing = strings.CutPrefix(rest, "--"); strings.Trim(rest, " \t") != "" {
			delimiter = false
		}
	}
	if !delimiter {
		stripped := strings.Trim(text, " \t\v\f\r")
		if s, ok := strings.CutPrefix(stripped, f.dash); ok && (s == "" || s == "--") {
			f.flag("boundary line with other white space")
		}
		if stripped != "" && !f.started {
			f.flag("text before the first boundary")
		}
		if stripped != "" && f.closed {
			f.flag("text after the closing boundary")
		}
		return
	}
	switch {
	case f.closed:
		f.flag("boundary after the closing boundary")
	case !f.started:
		f.started, f.crlf = true, cr
	case f.crlf && afterLF:
		f.flag("part ended by a bare LF")
	}
	if closing {
		f.closed = true
	}
}

// lineEnd notes how framing lines end. A backend that splits at CR LF only does not see the
// headers behind a bare LF.
func (f *framing) lineEnd(s string, cr bool) {
	framing := false
	switch f.region {
	case inPreamble, inContent:
		rest, ok := strings.CutPrefix(s, f.dash)
		if !ok {
			break
		}
		rest = strings.TrimRight(rest, "\r")
		rest, closing := strings.CutPrefix(rest, "--")
		if strings.Trim(rest, " \t") != "" {
			break
		}
		framing = true
		f.region = inPartHeaders
		if closing {
			f.region = inEpilogue
		}
	case inPartHeaders:
		framing = true
		if s == "" || s == "\r" {
			f.region = inContent
		}
	}
	if cr {
		f.sawCRLF = true
	} else if framing {
		f.sawBare = true
	}
}
