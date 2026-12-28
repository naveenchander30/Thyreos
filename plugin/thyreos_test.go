package thyreos

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	path string
	head map[string]any
	body string
}

// service is a scripted thyreos service: "attack" in a request and "leak" in a response block.
type service struct {
	*httptest.Server
	mu    sync.Mutex
	calls []call
}

func newService(t *testing.T) *service {
	s := &service{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		n := binary.BigEndian.Uint32(b)
		c := call{path: r.URL.Path, body: string(b[4+n:])}
		if err := json.Unmarshal(b[4:4+n], &c.head); err != nil {
			t.Error(err)
		}
		s.mu.Lock()
		s.calls = append(s.calls, c)
		s.mu.Unlock()
		switch {
		case c.head["discard"] == true:
			w.WriteHeader(204)
		case strings.Contains(c.body, "attack"), strings.Contains(c.body, "leak"):
			io.WriteString(w, `{"decision":{"action":"block","status":403},"request_id":"id-1"}`)
		case strings.Contains(c.body, "nonsense"):
			io.WriteString(w, `{}`)
		case c.head["expect_response"] == true:
			io.WriteString(w, `{"decision":{"action":"allow"},"request_id":"id-1","transaction":"id-1"}`)
		default:
			io.WriteString(w, `{"decision":{"action":"allow"},"request_id":"id-1"}`)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *service) seen() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call{}, s.calls...)
}

// front runs the plugin before app on a real server.
func front(t *testing.T, service string, app http.HandlerFunc, change func(*Config)) *httptest.Server {
	t.Helper()
	c := CreateConfig()
	c.ServiceURL = service
	if change != nil {
		change(c)
	}
	h, err := New(context.Background(), app, c, "test")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func responses(c *Config) { c.InspectResponses = true }

// raw performs a request without the transparent decompression of net/http.
func raw(t *testing.T, r *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := (&http.Transport{DisableCompression: true, DisableKeepAlives: true}).RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

func get(t *testing.T, url string) (*http.Response, string) {
	r, _ := http.NewRequest("GET", url, nil)
	return raw(t, r)
}

func echo(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	fmt.Fprintf(w, "%d %v %s", r.ContentLength, r.TransferEncoding, b)
}

type noLength struct{ io.Reader }

func TestRequestBodies(t *testing.T) {
	s := newService(t)
	for _, tt := range []struct {
		name, action string
		body         io.Reader
		status       int
		answer       string // of the echo app
		inspected    string
	}{
		{"none", "block", nil, 200, "0 [] ", ""},
		{"with length", "block", strings.NewReader("12345678"), 200, "8 [] 12345678", "12345678"},
		{"chunked", "block", noLength{strings.NewReader("1234")}, 200, "-1 [chunked] 1234", "1234"},
		{"over the limit", "block", strings.NewReader("123456789"), 413, "", ""},
		{"over the limit, chunked", "block", noLength{strings.NewReader("123456789")}, 413, "", ""},
		{"over the limit, partial", "partial", strings.NewReader("123456789abc"), 200, "12 [] 123456789abc", "12345678"},
		{"attack", "block", strings.NewReader("attack"), 403, "", "attack"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := front(t, s.URL, echo, func(c *Config) { c.MaxRequestBody, c.BodyLimitAction = 8, tt.action })
			before := len(s.seen())
			r, _ := http.NewRequest("POST", f.URL, tt.body)
			resp, got := raw(t, r)
			if resp.StatusCode != tt.status || (tt.status == 200 && got != tt.answer) {
				t.Errorf("%d %q", resp.StatusCode, got)
			}
			if tt.status != 200 && !strings.Contains(got, "Request ID: "+resp.Header.Get("X-Request-Id")) {
				t.Errorf("block answer %q", got)
			}
			calls := s.seen()[before:]
			if tt.status == 413 {
				if len(calls) != 0 {
					t.Error("the service was asked about a refused body")
				}
			} else if len(calls) != 1 || calls[0].body != tt.inspected {
				t.Errorf("inspected %+v", calls)
			}
		})
	}
}

func TestRequestHead(t *testing.T) {
	s := newService(t)
	f := front(t, s.URL, echo, nil)
	r, _ := http.NewRequest("GET", f.URL+"/a%2Fb;c?x=1;y=2", nil)
	r.URL.RawQuery = "x=1;y=\xff"
	r.Host = "shop.test"
	r.Header = http.Header{"B": {"2", "3"}, "A": {"caf\xe9"}, "User-Agent": {"ua"}}
	raw(t, r)
	head := s.seen()[0].head
	uri, _ := base64.StdEncoding.DecodeString(fmt.Sprint(head["uri_b64"]))
	if string(uri) != "/a%2Fb;c?x=1;y=\xff" || head["method"] != "GET" || head["proto"] != "HTTP/1.1" || head["remote_addr"] != "127.0.0.1" {
		t.Errorf("head %v, uri %q", head, uri)
	}
	want := []any{
		[]any{"Host", "shop.test"}, []any{"A", base64.StdEncoding.EncodeToString([]byte("caf\xe9")), "b64"},
		[]any{"B", "2"}, []any{"B", "3"}, []any{"Connection", "close"}, []any{"User-Agent", "ua"},
	}
	if !reflect.DeepEqual(head["headers"], want) {
		t.Errorf("headers %v\nwant    %v", head["headers"], want)
	}
}

func TestUpgrades(t *testing.T) {
	s := newService(t)
	var got http.Header
	f := front(t, s.URL, func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }, nil)
	for upgrade, keep := range map[string]bool{"websocket": true, "WebSocket": true, "h2c": false, "H2C": false, "x": false, "websocket, h2c": false, "": false} {
		r, _ := http.NewRequest("GET", f.URL, nil)
		r.Header.Set("Connection", "Upgrade, HTTP2-Settings")
		r.Header["Upgrade"] = []string{upgrade}
		r.Header.Set("Http2-Settings", "AAMAAABk")
		if resp, _ := raw(t, r); resp.StatusCode != 200 {
			t.Errorf("%q: status %d", upgrade, resp.StatusCode)
		}
		if _, kept := got["Upgrade"]; kept != keep {
			t.Errorf("%q: kept %t, want %t", upgrade, kept, keep)
		}
	}
	h := http.Header{"Upgrade": {"websocket", "h2c"}}
	if limitUpgrades(h); len(h) != 0 {
		t.Errorf("two headers: %v", h)
	}
}

func TestRequestTrailers(t *testing.T) {
	s := newService(t)
	var got http.Header
	f := front(t, s.URL, func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got = r.Trailer
	}, nil)
	r, _ := http.NewRequest("POST", f.URL, io.MultiReader(strings.NewReader("hello"))) // chunked
	r.Trailer = http.Header{"X-Late": {"value"}}
	raw(t, r)
	if got.Get("X-Late") != "value" {
		t.Errorf("the application got %v", got)
	}
	if head := fmt.Sprint(s.seen()[0].head["headers"]); !strings.Contains(head, "[X-Late value]") {
		t.Errorf("the service got %s", head)
	}
}

// A request the service cannot read is refused even if failures of the service are not.
func TestUnreadableRequestNeverPasses(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", 400) }))
	defer bad.Close()
	f := front(t, bad.URL, func(http.ResponseWriter, *http.Request) { t.Error("reached the application") },
		func(c *Config) { c.FailureMode = "open" })
	if resp, _ := get(t, f.URL); resp.StatusCode != 400 {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestServiceFailure(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer slow.Close()
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer broken.Close()
	for name, url := range map[string]string{"down": "http://127.0.0.1:1", "slow": slow.URL, "broken": broken.URL, "no decision": newService(t).URL} {
		for mode, want := range map[string]int{"closed": 503, "open": 200} {
			f := front(t, url, echo, func(c *Config) { c.FailureMode, c.Timeout = mode, "100ms" })
			r, _ := http.NewRequest("POST", f.URL, strings.NewReader("nonsense"))
			resp, body := raw(t, r)
			if resp.StatusCode != want || (want == 200 && body != "8 [] nonsense") {
				t.Errorf("%s, fail %s: %d %q", name, mode, resp.StatusCode, body)
			}
		}
	}
}

func zipped(s string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	io.WriteString(z, s)
	z.Close()
	return b.String()
}

func TestResponseInspection(t *testing.T) {
	long := strings.Repeat("x", 100)
	for _, tt := range []struct {
		name, kind, encoding, body string
		status                     int
		inspected                  string // "-": not inspected
	}{
		{"clean", "text/html; charset=utf-8", "", "hello", 200, "hello"},
		{"empty", "text/html", "", "", 200, ""},
		{"leak", "application/JSON", "", "a leak", 403, "a leak"},
		{"other type", "image/png", "", "a leak", 200, "-"},
		{"gzip, clean", "text/html", "gzip", zipped("hello"), 200, "hello"},
		{"gzip, leak", "text/html", "gzip", zipped("a leak"), 403, "a leak"},
		{"gzip bomb", "text/html", "gzip", zipped(strings.Repeat("x", 5000)), 200, strings.Repeat("x", 64)},
		{"not really gzip", "text/html", "gzip", "a leak", 403, "a leak"},
		{"brotli", "text/html", "br", "a leak", 200, "-"},
		{"long, leak at the start", "text/html", "", "leak" + long, 403, "leak" + long[:60]},
		{"long, leak behind the limit", "text/html", "", long + "leak", 200, long[:64]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newService(t)
			f := front(t, s.URL, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.kind)
				w.Header().Set("Set-Cookie", "secret=1")
				if tt.encoding != "" {
					w.Header().Set("Content-Encoding", tt.encoding)
				}
				for i := 0; i < len(tt.body); i += 7 {
					io.WriteString(w, tt.body[i:min(i+7, len(tt.body))])
				}
			}, func(c *Config) { c.InspectResponses, c.MaxResponseBody = true, 64 })
			resp, body := get(t, f.URL)
			if resp.StatusCode != tt.status {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if tt.status == 200 && (body != tt.body || resp.Header.Get("Content-Encoding") != tt.encoding || resp.Header.Get("Set-Cookie") == "") {
				t.Errorf("the response changed: %q %v", body, resp.Header)
			}
			if tt.status == 403 && (strings.Contains(body, "leak") || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Content-Encoding") != "") {
				t.Errorf("the block answer has parts of the response: %q %v", body, resp.Header)
			}
			if tt.inspected == "-" {
				waitFor(t, func() bool { c := s.seen(); return len(c) == 2 && c[1].head["discard"] == true })
			} else if c := s.seen(); len(c) != 2 || c[1].body != tt.inspected || c[1].head["transaction"] != "id-1" {
				t.Errorf("inspected %+v", c)
			}
		})
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("did not happen")
		}
	}
}

func TestResponsesWithoutBody(t *testing.T) {
	s := newService(t)
	f := front(t, s.URL, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/304" {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("Content-Length", "1234")
	}, responses)
	r, _ := http.NewRequest("HEAD", f.URL, nil)
	if resp, _ := raw(t, r); resp.StatusCode != 200 || resp.ContentLength != 1234 {
		t.Errorf("HEAD: %d, length %d", resp.StatusCode, resp.ContentLength)
	}
	if resp, _ := get(t, f.URL+"/304"); resp.StatusCode != 304 {
		t.Errorf("304: %d", resp.StatusCode)
	}
}

func TestTrailers(t *testing.T) {
	s := newService(t)
	f := front(t, s.URL, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", r.URL.Query().Get("type"))
		w.Header().Set("Trailer", "X-Sum")
		io.WriteString(w, "hello")
		w.Header().Set("X-Sum", "42")
		w.Header().Set("X-Late", "too late")
		w.Header().Set(http.TrailerPrefix+"X-More", "43")
	}, responses)
	for _, kind := range []string{"text/html", "image/png"} {
		resp, body := get(t, f.URL+"?type="+kind)
		if body != "hello" || resp.Trailer.Get("X-Sum") != "42" || resp.Trailer.Get("X-More") != "43" || resp.Header.Get("X-Sum") != "" || resp.Header.Get("X-Late") != "" {
			t.Errorf("%s: %q, trailer %v, header %v", kind, body, resp.Trailer, resp.Header)
		}
	}
}

func TestEventStream(t *testing.T) {
	s := newService(t)
	next := make(chan string)
	f := front(t, s.URL, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		for e := range next {
			io.WriteString(w, e) // no Flush on purpose, see autoFlush
		}
	}, func(c *Config) { c.InspectResponses = true; c.ResponseContentTypes = []string{"text/*"} })
	resp, err := http.Get(f.URL) // returns only if the headers are flushed before any event
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	for _, e := range []string{"data: 1\n\n", "data: 2\n\n"} {
		next <- e
		if n, _ := resp.Body.Read(buf); string(buf[:n]) != e {
			t.Errorf("got %q, want %q", buf[:n], e)
		}
	}
	close(next)
}

func TestEarlyHintsAndAbort(t *testing.T) {
	s := newService(t)
	f := front(t, s.URL, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(103)
		w.WriteHeader(201)
		io.WriteString(w, "partial")
		if r.URL.Path == "/abort" {
			panic(http.ErrAbortHandler)
		}
	}, responses)
	if resp, body := get(t, f.URL); resp.StatusCode != 201 || body != "partial" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	if resp, err := http.Get(f.URL + "/abort"); err == nil {
		resp.Body.Close()
		t.Errorf("an aborted response reached the client with status %d", resp.StatusCode)
	}
}

func TestLimitEncodings(t *testing.T) {
	for in, want := range map[string]string{
		"br": "identity", "gzip, deflate, br, zstd": "gzip", "br;q=1.0, GZIP ; q=0.5": "gzip", "gzip;q=0, br": "identity", "gzip;q=0.000": "identity", "*": "identity",
	} {
		h := http.Header{"Accept-Encoding": {in}}
		if limitEncodings(h); h.Get("Accept-Encoding") != want {
			t.Errorf("%q became %q, want %q", in, h.Get("Accept-Encoding"), want)
		}
	}
	h := http.Header{}
	if limitEncodings(h); len(h) != 0 {
		t.Errorf("a header was added: %v", h)
	}
}

func TestConfigErrors(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"url": func(c *Config) { c.ServiceURL = "localhost:9500" }, "timeout": func(c *Config) { c.Timeout = "5" },
		"failure mode": func(c *Config) { c.FailureMode = "ajar" }, "limit action": func(c *Config) { c.BodyLimitAction = "allow" },
		"limit": func(c *Config) { c.MaxResponseBody = 0 },
	} {
		c := CreateConfig()
		change(c)
		if _, err := New(context.Background(), http.NotFoundHandler(), c, "x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConnectionReuse(t *testing.T) {
	s := newService(t)
	addrs := map[string]bool{}
	var mu sync.Mutex
	inner := s.Config.Handler
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		addrs[r.RemoteAddr] = true
		mu.Unlock()
		inner.ServeHTTP(w, r)
	})
	f := front(t, s.URL, echo, nil)
	for range 10 {
		get(t, f.URL)
	}
	if len(addrs) != 1 {
		t.Errorf("%d connections for 10 requests in a row", len(addrs))
	}
}
