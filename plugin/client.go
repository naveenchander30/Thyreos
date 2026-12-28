package thyreos

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	contentType = "application/x-thyreos-1"
	// maxAnswer bounds a decision with all its matches.
	maxAnswer = 8 << 20
	// maxDiscards bounds the calls in flight that only tell the service to forget a transaction.
	maxDiscards = 32
)

type requestHead struct {
	Method         string     `json:"method"`
	URI            string     `json:"uri"`
	URIBase64      string     `json:"uri_b64,omitempty"`
	Proto          string     `json:"proto"`
	RemoteAddr     string     `json:"remote_addr"`
	Headers        [][]string `json:"headers"`
	ExpectResponse bool       `json:"expect_response"`
	BodyTruncated  bool       `json:"body_truncated,omitempty"`
}

// setURI keeps bytes that JSON cannot carry: the engine must see what the application sees.
func (h *requestHead) setURI(uri string) {
	h.URI = uri
	if !utf8.ValidString(uri) {
		h.URI = ""
		h.URIBase64 = base64.StdEncoding.EncodeToString([]byte(uri))
	}
}

type responseHead struct {
	Transaction string     `json:"transaction"`
	Status      int        `json:"status"`
	Proto       string     `json:"proto"`
	Headers     [][]string `json:"headers"`
	Discard     bool       `json:"discard,omitempty"`
}

type decision struct {
	Action string `json:"action"`
	Status int    `json:"status"`
}

// verdict is the part of the answer the plugin needs.
type verdict struct {
	Decision    decision `json:"decision"`
	RequestID   string   `json:"request_id"`
	Transaction string   `json:"transaction"`
}

// client talks to the service.
type client struct {
	base     string
	timeout  time.Duration
	http     *http.Client
	discards chan struct{}
}

func newClient(base string, timeout time.Duration) *client {
	dialer := &net.Dialer{Timeout: time.Second, KeepAlive: 30 * time.Second}
	return &client{
		base:    base,
		timeout: timeout,
		http: &http.Client{
			Transport: &http.Transport{
				// A closure, because Yaegi v1 gives the method value dialer.DialContext a wrong type.
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, addr)
				},
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 256,
				IdleConnTimeout:     60 * time.Second, // less than the service's own
				TLSHandshakeTimeout: 5 * time.Second,
				DisableCompression:  true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		discards: make(chan struct{}, maxDiscards),
	}
}

// The heads are encoded where their type is known: Yaegi v1 loses the fields of a struct that
// travels through an interface{} parameter first.

func (c *client) request(ctx context.Context, head *requestHead, body []byte) (*verdict, error) {
	b, err := json.Marshal(head)
	if err != nil {
		return nil, err
	}
	return c.call(ctx, "/v1/request", b, body)
}

func (c *client) response(ctx context.Context, head *responseHead, body []byte) (*verdict, error) {
	b, err := json.Marshal(head)
	if err != nil {
		return nil, err
	}
	return c.call(ctx, "/v1/response", b, body)
}

// discard closes a transaction in the background. If that fails it expires by itself.
func (c *client) discard(transaction string) {
	b, err := json.Marshal(&responseHead{Transaction: transaction, Headers: [][]string{}, Discard: true})
	if err != nil {
		return
	}
	select {
	case c.discards <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-c.discards }()
		resp, cancel, err := c.post(context.Background(), "/v1/response", b, nil)
		defer cancel()
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
}

func (c *client) call(ctx context.Context, path string, head, body []byte) (*verdict, error) {
	resp, cancel, err := c.post(ctx, path, head, body)
	defer cancel()
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusBadRequest && path == "/v1/request" {
		// The service works, but cannot read this request. That must not count as a failure of
		// the service: with failureMode open a client could then choose not to be inspected.
		return &verdict{Decision: decision{Action: "block", Status: http.StatusBadRequest}, RequestID: newID()}, nil
	}
	if resp.StatusCode != http.StatusOK {
		if len(answer) > 200 {
			answer = answer[:200]
		}
		return nil, fmt.Errorf("the service answered %d to %s: %s", resp.StatusCode, path, strings.TrimSpace(string(answer)))
	}
	v := &verdict{}
	if err := json.Unmarshal(answer, v); err != nil {
		return nil, fmt.Errorf("answer to %s: %w", path, err)
	}
	if v.Decision.Action != "allow" && v.Decision.Action != "block" {
		return nil, fmt.Errorf("answer to %s has no decision", path)
	}
	return v, nil
}

func (c *client) post(ctx context.Context, path string, head, body []byte) (*http.Response, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	frame := make([]byte, 4, 4+len(head)+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(head)))
	frame = append(frame, head...)
	frame = append(frame, body...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(frame))
	if err != nil {
		return nil, cancel, err
	}
	req.Header.Set("Content-Type", contentType)
	if path == "/v1/request" {
		// Not sent. It tells net/http that the call may be repeated when an idle connection
		// turns out to be closed, for example after a restart of the service.
		req.Header["X-Idempotency-Key"] = []string{}
	}
	resp, err := c.http.Do(req)
	return resp, cancel, err
}

// requestHeaders lists the headers with the two that net/http keeps elsewhere.
func requestHeaders(req *http.Request) [][]string {
	out := make([][]string, 0, len(req.Header)+2)
	// net/http lets a request without Host in only as HTTP/1.0, so on HTTP/1.1 it was sent empty.
	if req.Host != "" || (req.ProtoMajor == 1 && req.ProtoMinor >= 1) {
		out = append(out, wireHeader("Host", req.Host))
	}
	out = appendHeaders(out, req.Header)
	out = appendHeaders(out, req.Trailer) // sent after the body, which has been read by now
	if len(req.TransferEncoding) > 0 {
		out = append(out, wireHeader("Transfer-Encoding", strings.Join(req.TransferEncoding, ", ")))
	}
	return out
}

// appendHeaders sorts by name: the original order is lost, and a fixed one makes the same request
// get the same decision every time.
func appendHeaders(out [][]string, h http.Header) [][]string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, v := range h[name] {
			out = append(out, wireHeader(name, v))
		}
	}
	return out
}

func wireHeader(name, value string) []string {
	if utf8.ValidString(value) {
		return []string{name, value}
	}
	return []string{name, base64.StdEncoding.EncodeToString([]byte(value)), "b64"}
}
