package fields

import (
	"strings"

	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

// Body processor names, the values of REQBODY_PROCESSOR.
const (
	procURLEncoded = "URLENCODED"
	procMultipart  = "MULTIPART"
	procJSON       = "JSON"
	procXML        = "XML"
	procRaw        = "RAW"
)

const argsLimitMsg = "SecArgumentsLimit exceeded"

func (l Limits) withDefaults() Limits {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.MaxArgs, 1000)
	def(&l.MaxFiles, 100)
	def(&l.MaxJSONDepth, 1024)
	def(&l.MaxXMLDepth, 1024)
	def(&l.MaxRespBody, 524288)
	return l
}

// ParseHead reads the request line, headers, cookies and query string: everything the first
// rule phase needs. BodyProcessor is preset from the first Content-Type header for urlencoded
// and multipart bodies; rules select JSON and XML by changing it before ParseBody.
func ParseHead(r *httpmsg.Request, lim Limits) *Parsed {
	lim = lim.withDefaults()
	p := &Parsed{Method: r.Method, Protocol: r.Proto, RemoteAddr: r.RemoteAddr}
	p.parseURI(r.Method, r.URI, r.Proto)

	var truncated bool
	p.ArgsGet, truncated = parseQuery(p.QueryString, FromQuery, lim.MaxArgs)
	p.ArgsLimit = truncated
	p.ArgsSize = fieldsSize(p.ArgsGet)

	p.Headers = make([]Field, 0, len(r.Headers))
	seenType := false
	for _, h := range r.Headers {
		if h.Name == "" {
			continue
		}
		name, value := lowerHeader(h.Name), strings.Trim(h.Value, " \t")
		p.Headers = append(p.Headers, Field{name, value, FromHeader})
		switch name {
		case "cookie":
			p.Cookies = appendCookies(p.Cookies, value)
		case "content-type":
			// Applications read the first of several; so must we.
			if !seenType {
				seenType = true
				p.BodyProcessor = processorFor(value)
			}
		}
	}
	return p
}

func processorFor(contentType string) string {
	ct := strings.TrimSpace(contentType)
	switch {
	case hasPrefixFold(ct, "application/x-www-form-urlencoded"):
		return procURLEncoded
	case hasPrefixFold(ct, "multipart/form-data"), hasPrefixFold(ct, "multipart/mixed"):
		return procMultipart
	}
	return ""
}

// ParseBody reads the request body with p.BodyProcessor. With forceBody (which is
// ctl:forceRequestBodyVariable) a body without a processor is read as URLENCODED, so that
// REQUEST_BODY is set. Call it once per ParseHead.
func ParseBody(p *Parsed, r *httpmsg.Request, lim Limits, forceBody bool) {
	if len(r.Body) == 0 {
		return
	}
	lim = lim.withDefaults()
	p.BodyLength = len(r.Body)
	if p.BodyProcessor == "" {
		if !forceBody {
			return
		}
		p.BodyProcessor = procURLEncoded
	}
	body := string(r.Body)
	truncated := false
	reason := ""
	switch strings.ToUpper(p.BodyProcessor) {
	case procURLEncoded:
		p.Body = body
		p.ArgsPost, truncated = parseQuery(body, FromForm, lim.MaxArgs)
	case procRaw:
		p.Body = body
	case procMultipart:
		truncated, reason = parseMultipart(p, header(p.Headers, "content-type"), body, lim)
	case procJSON:
		truncated, reason = parseJSON(p, body, lim)
	case procXML:
		truncated, reason = parseXML(p, body, lim)
	default:
		reason = "invalid body processor"
	}
	if truncated {
		p.ArgsLimit = true
		p.bodyError(argsLimitMsg)
	}
	if reason != "" {
		p.bodyError(reason)
	}
	p.ArgsSize += fieldsSize(p.ArgsPost)
}

// ParseResponse adds the response to p. The body is kept only if the media type of a
// Content-Type header is one of contentTypes, and at most lim.MaxRespBody bytes of it.
func ParseResponse(p *Parsed, r *httpmsg.Response, lim Limits, contentTypes []string) {
	lim = lim.withDefaults()
	p.Status, p.RespProtocol = r.Status, r.Proto
	p.RespHeaders = make([]Field, 0, len(r.Headers))
	inspect := false
	for _, h := range r.Headers {
		if h.Name == "" {
			continue
		}
		name, value := lowerHeader(h.Name), strings.Trim(h.Value, " \t")
		p.RespHeaders = append(p.RespHeaders, Field{name, value, FromHeader})
		if name == "content-type" && !inspect {
			mediaType, _, _ := strings.Cut(value, ";")
			mediaType = strings.TrimSpace(mediaType)
			for _, t := range contentTypes {
				if strings.EqualFold(mediaType, t) {
					inspect = true
					break
				}
			}
		}
	}
	p.RespBody = ""
	if inspect {
		p.RespBody = string(r.Body[:min(len(r.Body), lim.MaxRespBody)])
	}
}

// RepeatedHeaders returns, for every request header sent more than once, its values joined
// with ", ", as a backend may read them. Coraza shows rules on REQUEST_HEADERS these values
// after the separate ones (but does not count them in &REQUEST_HEADERS).
func (p *Parsed) RepeatedHeaders() []Field {
	var out []Field
	var values map[string][]string
	for i, h := range p.Headers {
		if values == nil {
			// Usually nothing repeats: find that out without allocating.
			if len(p.Headers) <= 64 {
				if !hasName(p.Headers[:i], h.Name) {
					continue
				}
			}
			values = make(map[string][]string, len(p.Headers))
			for _, e := range p.Headers {
				values[e.Name] = append(values[e.Name], e.Value)
			}
		}
		if v := values[h.Name]; len(v) > 1 {
			out = append(out, Field{h.Name, strings.Join(v, ", "), FromHeader})
			delete(values, h.Name)
		}
	}
	return out
}

func hasName(fs []Field, name string) bool {
	for i := range fs {
		if fs[i].Name == name {
			return true
		}
	}
	return false
}

// bodyError adds a reason to REQBODY_ERROR_MSG, prefixed with the processor.
func (p *Parsed) bodyError(reason string) {
	if p.BodyProcessor != "" {
		reason = p.BodyProcessor + ": " + reason
	}
	if p.BodyError != "" {
		reason = p.BodyError + "; " + reason
	}
	p.BodyError = reason
}

func fieldsSize(fs []Field) int {
	n := 0
	for i := range fs {
		n += len(fs[i].Name) + len(fs[i].Value)
	}
	return n
}

// header returns the first value of the lower-case header name.
func header(fs []Field, name string) string {
	for i := range fs {
		if fs[i].Name == name {
			return fs[i].Value
		}
	}
	return ""
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// commonHeaders saves allocating the lower-case form of the usual names.
var commonHeaders = func() map[string]string {
	m := map[string]string{}
	for _, n := range []string{
		"Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language", "Accept-Ranges",
		"Access-Control-Allow-Origin", "Access-Control-Request-Headers",
		"Access-Control-Request-Method", "Age", "Authorization", "Cache-Control", "Connection",
		"Content-Encoding", "Content-Language", "Content-Length", "Content-Security-Policy",
		"Content-Type", "Cookie", "Date", "Dnt", "Etag", "ETag", "Expires", "Forwarded", "Host",
		"If-Modified-Since", "If-None-Match", "Last-Modified", "Location", "Origin", "Pragma",
		"Range", "Referer", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
		"Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User", "Server",
		"Set-Cookie", "Strict-Transport-Security", "Te", "Transfer-Encoding",
		"Upgrade-Insecure-Requests", "User-Agent", "Vary", "Via", "X-Content-Type-Options",
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port", "X-Forwarded-Proto",
		"X-Forwarded-Server", "X-Frame-Options", "X-Powered-By", "X-Real-Ip", "X-Request-Id",
		"X-Requested-With",
	} {
		m[n] = strings.ToLower(n)
	}
	return m
}()

func lowerHeader(name string) string {
	if l, ok := commonHeaders[name]; ok {
		return l
	}
	return strings.ToLower(name)
}
