// Package httpmsg holds the HTTP messages the engine judges, exactly as they were received.
package httpmsg

// Header is one header line. Order and duplicates are kept.
type Header struct{ Name, Value string }

// Request is a request as the client sent it.
type Request struct {
	Method     string
	URI        string   // request target, undecoded: path plus optional ?query
	Proto      string   // for example "HTTP/1.1"
	RemoteAddr string   // client IP, no port
	Headers    []Header // includes Host if the client sent one
	Body       []byte
	// BodyTruncated says that Body is only the start of what the client sent.
	BodyTruncated bool
}

// Response is the application's answer.
type Response struct {
	Status  int
	Proto   string
	Headers []Header
	Body    []byte
}
