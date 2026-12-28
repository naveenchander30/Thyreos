package thyreos

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"strings"
)

// Modes of a responseWriter.
const (
	modeUndecided = iota // no status yet
	modeBuffer           // holding the response back for inspection
	modePass             // everything goes straight to the client
	modeBlocked          // the client got the block answer, the rest is dropped
	modeHijacked         // the connection belongs to someone else (WebSocket)
)

// responseWriter holds back the beginning of a response that is to be inspected, and passes
// on every other response as it comes.
type responseWriter struct {
	m           *middleware
	rw          http.ResponseWriter
	req         *http.Request
	transaction string // empty once it was used

	before    http.Header // headers set by others before the application answered
	mode      int
	autoFlush bool
	status    int
	header    http.Header // the headers as they were when the status was sent
	buf       []byte
}

func newResponseWriter(m *middleware, rw http.ResponseWriter, req *http.Request, transaction string) *responseWriter {
	return &responseWriter{m: m, rw: rw, req: req, transaction: transaction, before: rw.Header().Clone()}
}

// Header implements http.ResponseWriter.
func (w *responseWriter) Header() http.Header { return w.rw.Header() }

// WriteHeader implements http.ResponseWriter.
func (w *responseWriter) WriteHeader(status int) {
	if w.mode != modeUndecided {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.rw.WriteHeader(status) // 103 Early Hints and the like; the real status follows
		return
	}
	h := w.rw.Header()
	if w.inspectable(status, h) {
		w.mode = modeBuffer
		w.status = status
		w.header = h.Clone()
		return
	}
	w.mode = modePass
	// Traefik's older interpreter hides Flush of this type from the proxy, so a response that
	// arrives in pieces is flushed here, piece by piece.
	w.autoFlush = h.Get("Content-Length") == ""
	w.rw.WriteHeader(status)
	kind := mediaType(h)
	if kind == "text/event-stream" || strings.HasPrefix(kind, "application/grpc") {
		w.flush() // the client waits for the headers before the first event exists
	}
}

// Write implements http.ResponseWriter.
func (w *responseWriter) Write(p []byte) (int, error) {
	if w.mode == modeUndecided {
		w.WriteHeader(http.StatusOK)
	}
	switch w.mode {
	case modeBlocked:
		return len(p), nil // an error would make the proxy abort the connection
	case modeBuffer:
		w.buf = append(w.buf, p...)
		if int64(len(w.buf)) > w.m.maxResponse {
			w.decide()
		}
		return len(p), nil
	}
	n, err := w.rw.Write(p)
	if err == nil && w.autoFlush && w.mode == modePass {
		w.flush()
	}
	return n, err
}

// Flush implements http.Flusher. While a response is held back there is nothing to flush.
func (w *responseWriter) Flush() {
	if w.mode == modeUndecided {
		w.WriteHeader(http.StatusOK)
	}
	if w.mode == modePass {
		w.flush()
	}
}

func (w *responseWriter) flush() {
	if f, ok := w.rw.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack implements http.Hijacker.
func (w *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.rw.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	conn, brw, err := h.Hijack()
	if err == nil {
		w.mode = modeHijacked
	}
	return conn, brw, err
}

// finish sends a response that ended while it was held back.
func (w *responseWriter) finish() {
	if w.mode == modeUndecided {
		w.WriteHeader(http.StatusOK) // what net/http does for a handler that sent nothing
	}
	if w.mode == modeBuffer {
		w.decide()
	}
}

// release lets the service forget a transaction whose response was not inspected.
func (w *responseWriter) release() {
	if w.transaction != "" {
		w.m.client.discard(w.transaction)
		w.transaction = ""
	}
}

// decide has the held back part judged and then sends it or the block answer.
func (w *responseWriter) decide() {
	body := w.buf
	if int64(len(body)) > w.m.maxResponse {
		body = body[:w.m.maxResponse]
	}
	sent := w.header.Clone()
	if isGzip(sent) {
		if plain, ok := gunzip(body, w.m.maxResponse); ok {
			body = plain
			sent.Del("Content-Encoding")
			sent.Del("Content-Length")
		}
	}
	head := responseHead{Transaction: w.transaction, Status: w.status, Proto: w.req.Proto, Headers: appendHeaders([][]string{}, sent)}
	id := w.transaction
	w.transaction = ""
	v, err := w.m.client.response(w.req.Context(), &head, body)
	status := 0
	switch {
	case err != nil:
		w.m.logFailure(w.req, "response to "+id, err)
		if !w.m.failOpen {
			status = http.StatusServiceUnavailable
		}
	case v.Decision.Action == "block":
		status = v.Decision.Status
		id = v.RequestID
		if status < 400 || status > 599 {
			status = http.StatusForbidden
		}
	}
	if status != 0 {
		w.mode = modeBlocked
		w.buf = nil
		replaceHeader(w.rw.Header(), w.before) // nothing of the application's answer may remain
		refuse(w.rw, status, id)
		w.flush()
		return
	}
	w.pass()
}

// pass sends what was held back. Headers the application changed after its status line are put
// back afterwards: those are trailers.
func (w *responseWriter) pass() {
	late := w.rw.Header().Clone()
	replaceHeader(w.rw.Header(), w.header)
	w.mode = modePass
	w.autoFlush = w.header.Get("Content-Length") == ""
	w.rw.WriteHeader(w.status)
	if len(w.buf) > 0 {
		_, _ = w.rw.Write(w.buf) // an error comes back at the next write, or nobody is left to tell
	}
	w.buf = nil
	replaceHeader(w.rw.Header(), late)
	if hasTrailers(w.header, late) {
		w.flush() // trailers need the chunked encoding, which a flush forces
	}
}

func hasTrailers(announced, late http.Header) bool {
	if announced.Get("Trailer") != "" {
		return true
	}
	for name := range late {
		if strings.HasPrefix(name, http.TrailerPrefix) {
			return true
		}
	}
	return false
}

func replaceHeader(dst, src http.Header) {
	for name := range dst {
		delete(dst, name)
	}
	for name, values := range src {
		dst[name] = values
	}
}

// inspectable reports whether the response has a body of a configured type in an encoding
// this plugin can read.
func (w *responseWriter) inspectable(status int, h http.Header) bool {
	if w.req.Method == http.MethodHead || status < 200 || status == http.StatusNoContent || status == http.StatusNotModified {
		return false
	}
	kind := mediaType(h)
	if kind == "" || kind == "text/event-stream" {
		return false
	}
	encoding := strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
	if encoding != "" && encoding != "identity" && !isGzip(h) {
		return false
	}
	for _, t := range w.m.contentTypes {
		if t == kind || (strings.HasSuffix(t, "/*") && strings.HasPrefix(kind, t[:len(t)-1])) {
			return true
		}
	}
	return false
}

func mediaType(h http.Header) string {
	kind := h.Get("Content-Type")
	if i := strings.IndexByte(kind, ';'); i >= 0 {
		kind = kind[:i]
	}
	return strings.ToLower(strings.TrimSpace(kind))
}

func isGzip(h http.Header) bool {
	e := strings.ToLower(strings.TrimSpace(strings.Join(h.Values("Content-Encoding"), ",")))
	return e == "gzip" || e == "x-gzip"
}

// gunzip unpacks at most limit bytes. A body that was cut off gives what can be read of it.
func gunzip(b []byte, limit int64) ([]byte, bool) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, false
	}
	plain, _ := io.ReadAll(io.LimitReader(r, limit))
	return plain, true
}

// limitEncodings asks the application for an encoding that can be inspected. Otherwise a
// client could switch response inspection off by accepting only Brotli.
func limitEncodings(h http.Header) {
	if len(h.Values("Accept-Encoding")) == 0 {
		return
	}
	for _, part := range strings.Split(strings.ToLower(strings.Join(h.Values("Accept-Encoding"), ",")), ",") {
		fields := strings.Split(strings.ReplaceAll(part, " ", ""), ";")
		if fields[0] != "gzip" {
			continue
		}
		refused := len(fields) > 1 && strings.HasPrefix(fields[1], "q=") && strings.Trim(fields[1][2:], "0.") == "" // q=0
		if !refused {
			h.Set("Accept-Encoding", "gzip")
			return
		}
	}
	h.Set("Accept-Encoding", "identity")
}
