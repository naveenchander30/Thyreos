package fields

import (
	"net/url"
	"strings"
)

// parseURI sets the request line variables. REQUEST_URI is the path and query without scheme
// and host, percent-decoded once; REQUEST_FILENAME is its decoded path; QUERY_STRING stays as
// sent. A target that a strict URI parser would refuse sets URIError and is still taken apart.
func (p *Parsed) parseURI(method, uri, proto string) {
	p.URIRaw = uri
	p.RequestLine = method + " " + uri + " " + proto

	// Servers disagree about a raw '#': take it out of the path, but keep the query.
	if hash := strings.IndexByte(uri, '#'); hash >= 0 {
		p.URIError = true
		switch q := strings.IndexByte(uri, '?'); {
		case q < 0:
			uri = uri[:hash]
		case hash < q:
			uri = uri[:hash] + uri[q:]
		}
	}

	switch {
	case strings.HasPrefix(uri, "/"):
		p.originForm(uri)
		if hasControl(uri) || !validEscapes(p.Filename, uri) {
			p.URIError = true
		}
	case method == "CONNECT" && !strings.ContainsAny(uri, "/?"):
		// "host:port" has neither path nor query.
		p.URI = percentDecode(uri)
		if u, err := url.ParseRequestURI("http://" + uri); err != nil || u.Hostname() == "" {
			p.URIError = true
		}
	default:
		if method == "CONNECT" {
			uri = "http://" + uri
		}
		p.otherForm(uri)
	}

	p.Basename = p.Filename
	if i := strings.LastIndexAny(p.Filename, `/\`); i >= 0 && i+1 < len(p.Filename) {
		p.Basename = p.Filename[i+1:]
	}
}

// originForm splits "path?query".
func (p *Parsed) originForm(target string) {
	path, query, hasQuery := strings.Cut(target, "?")
	p.Filename = percentDecode(path)
	p.QueryString = query
	switch {
	case !hasQuery:
		p.URI = p.Filename
	case len(p.Filename) == len(path) && strings.IndexByte(query, '%') < 0:
		p.URI = target
	default:
		p.URI = percentDecode(target)
	}
}

// otherForm handles absolute-form targets, "*" and everything malformed.
func (p *Parsed) otherForm(uri string) {
	target := stripAuthority(uri)
	u, err := url.ParseRequestURI(uri)
	if err != nil {
		p.URIError = true
		p.originForm(target)
		return
	}
	p.URI = percentDecode(target)
	p.QueryString = u.RawQuery
	switch {
	case u.Opaque != "": // "scheme:rest"
		p.URIError = true
		p.Filename = percentDecode(u.Opaque)
	case u.Path == "":
		p.Filename = "/"
	default:
		p.Filename = u.Path
	}
}

// stripAuthority removes scheme and authority from a target that starts with a scheme. It
// works on the text so that targets the URL parser refuses are cut the same way.
func stripAuthority(uri string) string {
	scheme, rest, ok := strings.Cut(uri, ":")
	if !ok || !isScheme(scheme) {
		return uri
	}
	if authority, ok := strings.CutPrefix(rest, "//"); ok {
		i := strings.IndexAny(authority, "/?")
		if i < 0 {
			return "/"
		}
		rest = authority[i:]
	}
	if rest == "" || rest[0] == '?' {
		return "/" + rest
	}
	return rest
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := 'a' <= c|0x20 && c|0x20 <= 'z'
		if !letter && (i == 0 || !('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return s != ""
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// validEscapes reports whether every '%' in the path of target starts an escape. decoded is
// the decoded path: if no escape was left out, it is two bytes shorter per '%'.
func validEscapes(decoded, target string) bool {
	path, _, _ := strings.Cut(target, "?")
	if len(decoded) == len(path) {
		return strings.IndexByte(path, '%') < 0
	}
	return len(path)-len(decoded) == 2*strings.Count(path, "%")
}
