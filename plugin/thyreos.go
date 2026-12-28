// Package thyreos is a Traefik middleware plugin that lets the thyreos service judge requests and,
// if configured, responses.
//
// Traefik interprets this code (Yaegi). It therefore uses only the standard library, moves
// messages around, and leaves every decision to the service.
//
// Yaegi v1 runs some valid Go wrongly without an error. Known cases, to be avoided here:
// assigning several struct fields in one statement (x.a, x.b = 1, 2 changes nothing), method
// values such as dialer.DialContext, and passing a struct through interface{} to encoding/json.
// deploy/e2e tests the plugin in both interpreters; compiled tests do not notice these.
package thyreos

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the middleware configuration in Traefik.
type Config struct {
	// ServiceURL is the address of the thyreos service.
	ServiceURL string `json:"serviceURL,omitempty" yaml:"serviceURL,omitempty"`
	// Timeout limits one call to the service, for example "5s".
	Timeout string `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	// FailureMode says what happens when the service gives no decision: "closed" answers
	// 503, "open" lets the message pass uninspected.
	FailureMode string `json:"failureMode,omitempty" yaml:"failureMode,omitempty"`

	// MaxRequestBody is how many bytes of a request body are held in memory and inspected.
	MaxRequestBody int64 `json:"maxRequestBody,omitempty" yaml:"maxRequestBody,omitempty"`
	// BodyLimitAction is for larger bodies: "block" answers 413, "partial" inspects the
	// first MaxRequestBody bytes and forwards everything.
	BodyLimitAction string `json:"bodyLimitAction,omitempty" yaml:"bodyLimitAction,omitempty"`

	// InspectResponses turns on response inspection.
	InspectResponses bool `json:"inspectResponses,omitempty" yaml:"inspectResponses,omitempty"`
	// ResponseContentTypes are the media types inspected; "text/*" covers a whole family.
	ResponseContentTypes []string `json:"responseContentTypes,omitempty" yaml:"responseContentTypes,omitempty"`
	// MaxResponseBody is how many bytes of a response are held back and inspected. The rest of a
	// longer response is streamed.
	MaxResponseBody int64 `json:"maxResponseBody,omitempty" yaml:"maxResponseBody,omitempty"`
}

// CreateConfig returns the defaults. The list of content types is filled in by New: Traefik
// would merge a configured list into a default one element by element.
func CreateConfig() *Config {
	return &Config{
		ServiceURL:      "http://127.0.0.1:9500",
		Timeout:         "5s",
		FailureMode:     "closed",
		MaxRequestBody:  1 << 20,
		BodyLimitAction: "block",
		MaxResponseBody: 512 << 10,
	}
}

var defaultContentTypes = []string{
	"text/html", "text/plain", "text/xml", "application/json", "application/xml", "application/xhtml+xml", "application/problem+json",
}

type middleware struct {
	next   http.Handler
	name   string
	client *client

	failOpen     bool
	maxRequest   int64
	partial      bool
	responses    bool
	contentTypes []string
	maxResponse  int64
}

// New builds the middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	base, err := url.Parse(config.ServiceURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("thyreos: serviceURL %q is not an http or https address", config.ServiceURL)
	}
	timeout, err := time.ParseDuration(config.Timeout)
	if err != nil || timeout <= 0 {
		return nil, fmt.Errorf("thyreos: timeout %q is not a positive duration such as 5s", config.Timeout)
	}
	if config.FailureMode != "closed" && config.FailureMode != "open" {
		return nil, fmt.Errorf("thyreos: failureMode %q is not closed or open", config.FailureMode)
	}
	if config.BodyLimitAction != "block" && config.BodyLimitAction != "partial" {
		return nil, fmt.Errorf("thyreos: bodyLimitAction %q is not block or partial", config.BodyLimitAction)
	}
	if config.MaxRequestBody <= 0 || config.MaxResponseBody <= 0 {
		return nil, errors.New("thyreos: maxRequestBody and maxResponseBody must be positive")
	}
	m := &middleware{
		next:        next,
		name:        name,
		client:      newClient(strings.TrimSuffix(config.ServiceURL, "/"), timeout),
		failOpen:    config.FailureMode == "open",
		maxRequest:  config.MaxRequestBody,
		partial:     config.BodyLimitAction == "partial",
		responses:   config.InspectResponses,
		maxResponse: config.MaxResponseBody,
	}
	types := config.ResponseContentTypes
	if len(types) == 0 {
		types = defaultContentTypes
	}
	for _, t := range types {
		m.contentTypes = append(m.contentTypes, strings.ToLower(strings.TrimSpace(t)))
	}
	return m, nil
}

// ServeHTTP implements http.Handler.
func (m *middleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	limitUpgrades(req.Header)
	body, truncated, status := m.readBody(req)
	if status != 0 {
		id := newID()
		m.log("request %s refused with %d before inspection: %s %s", id, status, req.Method, req.URL.Path)
		refuse(rw, status, id)
		return
	}

	head := requestHead{
		Method:         req.Method,
		Proto:          req.Proto,
		Headers:        requestHeaders(req),
		ExpectResponse: m.responses,
		BodyTruncated:  truncated,
	}
	head.setURI(requestURI(req))
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		head.RemoteAddr = host
	}
	v, err := m.client.request(req.Context(), &head, body)
	if err != nil {
		id := newID()
		m.logFailure(req, "request "+id, err)
		if !m.failOpen {
			refuse(rw, http.StatusServiceUnavailable, id)
			return
		}
		m.next.ServeHTTP(rw, req)
		return
	}
	if v.Decision.Action == "block" {
		refuse(rw, v.Decision.Status, v.RequestID)
		return
	}
	if v.Transaction == "" { // responses are not inspected, or the service wants none
		m.next.ServeHTTP(rw, req)
		return
	}

	limitEncodings(req.Header)
	w := newResponseWriter(m, rw, req, v.Transaction)
	defer w.release()
	m.next.ServeHTTP(w, req)
	w.finish() // not deferred: after a panic (an aborted response) nothing may be sent
}

// readBody takes the part of the body to inspect and puts the body back together for the
// application. A status other than 0 refuses the request.
func (m *middleware) readBody(req *http.Request) (body []byte, truncated bool, status int) {
	// After CONNECT (also WebSocket over HTTP/2) the body is a tunnel without an end.
	if req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0 || req.Method == http.MethodConnect {
		return nil, false, 0
	}
	if req.ContentLength > m.maxRequest && !m.partial {
		return nil, false, http.StatusRequestEntityTooLarge
	}
	original := req.Body
	body, err := io.ReadAll(io.LimitReader(original, m.maxRequest+1))
	if err != nil {
		return nil, false, http.StatusBadRequest
	}
	// Content-Length stays as it is, and trailers have been filled in if the end was reached.
	// The server closes the original body itself.
	req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), original))
	if int64(len(body)) > m.maxRequest {
		if !m.partial {
			return nil, false, http.StatusRequestEntityTooLarge
		}
		return body[:m.maxRequest], true, 0
	}
	return body, false, 0
}

// limitUpgrades leaves WebSocket as the only protocol a client can switch to. Any other one, for
// example HTTP/2 without encryption, would be a tunnel to the application that nobody inspects.
// Without the header the application answers in the protocol it was asked in, as HTTP allows.
func limitUpgrades(h http.Header) {
	values := h.Values("Upgrade")
	if len(values) == 0 || (len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "websocket")) {
		return
	}
	h.Del("Upgrade")
	h.Del("Http2-Settings")
}

func requestURI(req *http.Request) string {
	if req.RequestURI != "" {
		return req.RequestURI
	}
	return req.URL.RequestURI()
}

// refuse answers with nothing but a status and an id. The reasons are in the service's log.
func refuse(rw http.ResponseWriter, status int, id string) {
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	text := "Request blocked.\nRequest ID: " + id + "\n"
	h := rw.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(text)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Request-Id", id)
	rw.WriteHeader(status)
	_, _ = io.WriteString(rw, text)
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *middleware) logFailure(req *http.Request, what string, err error) {
	if req.Context().Err() != nil {
		return // the client left; that says nothing about the service
	}
	m.log("%s: no decision (fail open: %t): %v", what, m.failOpen, err)
}

// log writes to Traefik's log. Parts of a request may be in the line, so control characters are
// replaced.
func (m *middleware) log(format string, args ...interface{}) {
	line := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return '?'
		}
		return r
	}, fmt.Sprintf(format, args...))
	_, _ = os.Stderr.WriteString("thyreos " + m.name + ": " + line + "\n")
}
