package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/server/fakeengine"
)

// syncBuffer is a decision log target the test can read while the server runs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newTest(t *testing.T, o Options) (*Server, *fakeengine.Engine) {
	t.Helper()
	e := &fakeengine.Engine{}
	o.Logger = slog.New(slog.DiscardHandler)
	s, err := New(e, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		if o, c, d := e.Opened.Load(), e.Closed.Load(), e.DoubleClose.Load(); o != c || d != 0 {
			t.Errorf("transactions: %d opened, %d closed, %d closed twice", o, c, d)
		}
	})
	return s, e
}

func frame(head string, body string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(head)))
	return append(append(b, head...), body...)
}

func post(s *Server, path string, b []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.Header.Set("Content-Type", ContentType)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) verdict {
	t.Helper()
	var v verdict
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func open(t *testing.T, s *Server) string {
	t.Helper()
	v := decode(t, post(s, "/v1/request", frame(`{"method":"GET","uri":"/p?token=s3cret","remote_addr":"192.0.2.1","headers":[["Host","h.test"]],"expect_response":true}`, "")))
	if v.Transaction == "" {
		t.Fatal("no transaction")
	}
	return v.Transaction
}

func TestRequest(t *testing.T) {
	tests := []struct {
		name, head, body string
		action           engine.Action
		status           int
		transaction      bool
	}{
		{"allowed", `{"method":"GET","uri":"/","headers":[]}`, "", "allow", 0, false},
		{"allowed, response wanted", `{"method":"GET","uri":"/","expect_response":true}`, "", "allow", 0, true},
		{"blocked by body", `{"method":"POST","uri":"/","expect_response":true}`, "an attack", "block", 403, false},
		{"blocked by header", `{"method":"GET","uri":"/","headers":[["X","attack"]]}`, "", "block", 403, false},
		{"engine panic", `{"method":"GET","uri":"/enginepanic","expect_response":true}`, "", "block", 503, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := newTest(t, Options{})
			v := decode(t, post(s, "/v1/request", frame(tt.head, tt.body)))
			if v.Decision.Action != tt.action || v.Decision.Status != tt.status || (v.Transaction != "") != tt.transaction || len(v.RequestID) != 32 {
				t.Errorf("got %+v", v)
			}
		})
	}
}

func TestRequestReachesEngineUnchanged(t *testing.T) {
	s, e := newTest(t, Options{})
	raw := "caf\xe9\x00<&>"
	head := fmt.Sprintf(`{"method":"PUT","uri":"ignored","uri_b64":%q,"proto":"HTTP/2.0","remote_addr":"2001:db8::1","headers":[["Host","a"],["X-A","1"],["x-a","2"],["X-Raw",%q,"b64"]]}`,
		base64.StdEncoding.EncodeToString([]byte("/\xff?a=1;b=2")), base64.StdEncoding.EncodeToString([]byte(raw)))
	decode(t, post(s, "/v1/request", frame(head, "\x00\xff body")))
	got := e.Last.Load()
	if got.Method != "PUT" || got.URI != "/\xff?a=1;b=2" || got.Proto != "HTTP/2.0" || got.RemoteAddr != "2001:db8::1" || string(got.Body) != "\x00\xff body" {
		t.Errorf("got %+v", got)
	}
	want := []engine.Header{{Name: "Host", Value: "a"}, {Name: "X-A", Value: "1"}, {Name: "x-a", Value: "2"}, {Name: "X-Raw", Value: raw}}
	if fmt.Sprint(got.Headers) != fmt.Sprint(want) {
		t.Errorf("headers %q", got.Headers)
	}
}

func TestMalformedFrames(t *testing.T) {
	huge := binary.BigEndian.AppendUint32(nil, 1<<32-1)
	tests := map[string][]byte{
		"empty":             nil,
		"short length":      {0, 0},
		"huge length":       append(huge, "{}"...),
		"head cut off":      append([]byte{0, 0, 0, 200}, "{}"...),
		"empty head":        {0, 0, 0, 0},
		"not JSON":          frame("nope", ""),
		"two values":        frame(`{"method":"GET","uri":"/"}{}`, ""),
		"unknown key":       frame(`{"method":"GET","uri":"/","bogus":1}`, ""),
		"no method":         frame(`{"uri":"/"}`, ""),
		"no uri":            frame(`{"method":"GET"}`, ""),
		"header of one":     frame(`{"method":"GET","uri":"/","headers":[["a"]]}`, ""),
		"header bad marker": frame(`{"method":"GET","uri":"/","headers":[["a","b","c"]]}`, ""),
		"header bad base64": frame(`{"method":"GET","uri":"/","headers":[["a","*","b64"]]}`, ""),
	}
	s, e := newTest(t, Options{})
	for name, b := range tests {
		if w := post(s, "/v1/request", b); w.Code != 400 {
			t.Errorf("%s: status %d, want 400", name, w.Code)
		}
	}
	if e.Last.Load() != nil {
		t.Error("a malformed frame reached the engine")
	}
	r := httptest.NewRequest("POST", "/v1/request", nil)
	w := httptest.NewRecorder()
	if s.Handler().ServeHTTP(w, r); w.Code != 415 {
		t.Errorf("wrong content type: %d, want 415", w.Code)
	}
	w = httptest.NewRecorder()
	if s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/v1/request", nil)); w.Code != 405 {
		t.Errorf("GET: %d, want 405", w.Code)
	}
}

func TestBodyLimit(t *testing.T) {
	head := `{"method":"POST","uri":"/"}`
	for _, tt := range []struct {
		name   string
		policy Policy
		body   string
		status int // 0: allowed
		seen   int // body bytes the engine got, -1: engine not called
	}{
		{"exactly at the limit", PolicyBlock, "12345678", 0, 8},
		{"over, block", PolicyBlock, "123456789", 413, -1},
		{"over, partial", PolicyPartial, "123456789", 0, 8},
		{"attack behind the limit", PolicyPartial, "12345678attack", 0, 8},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, e := newTest(t, Options{MaxBody: 8, BodyLimitAction: tt.policy})
			v := decode(t, post(s, "/v1/request", frame(head, tt.body)))
			seen := -1
			if r := e.Last.Load(); r != nil {
				seen = len(r.Body)
			}
			if v.Decision.Status != tt.status || seen != tt.seen {
				t.Errorf("status %d, engine saw %d; want %d, %d", v.Decision.Status, seen, tt.status, tt.seen)
			}
		})
	}
}

// slow is an engine that holds every request until release is closed.
type slow struct {
	fakeengine.Engine
	running atomic.Int64
	release chan struct{}
}

func (e *slow) Begin(r *engine.Request) (engine.Transaction, engine.Decision) {
	if len(r.Body) >= largeMessage {
		e.running.Add(1)
		<-e.release
	}
	return e.Engine.Begin(r)
}

func TestLargeMessagesLeaveRoomForSmallOnes(t *testing.T) {
	e := &slow{release: make(chan struct{})}
	s, err := New(e, Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const head = `{"method":"POST","uri":"/"}`
	places := s.gate.freeLarge
	var wg sync.WaitGroup
	codes := make(chan int, places+1)
	for range places + 1 {
		wg.Go(func() {
			codes <- decode(t, post(s, "/v1/request", frame(head, strings.Repeat("a", largeMessage)))).Decision.Status
		})
	}
	eventually(t, "the places are taken", func() bool { return e.running.Load() == int64(places) })
	if v := decode(t, post(s, "/v1/request", frame(head, "small"))); v.Decision.Action != engine.ActionAllow {
		t.Errorf("small request: %+v", v.Decision)
	}
	if code := <-codes; code != 503 { // the one too many, after maxWait
		t.Errorf("status %d", code)
	}
	if n := e.running.Load(); n != int64(places) {
		t.Errorf("%d large requests at once, %d places", n, places)
	}
	close(e.release)
	wg.Wait()
	if v := decode(t, post(s, "/v1/request", frame(head, strings.Repeat("a", largeMessage)))); v.Decision.Action != engine.ActionAllow {
		t.Errorf("after the rush: %+v", v.Decision)
	}
	if s.metrics.busy.Load() != 1 {
		t.Errorf("busy = %d", s.metrics.busy.Load())
	}
}

func TestLargeHeadersAreRead(t *testing.T) {
	s, e := newTest(t, Options{})
	value := strings.Repeat("<", 1<<20) // six times as long in JSON
	b, _ := json.Marshal(map[string]any{"method": "GET", "uri": "/", "headers": [][]string{{"X-A", value}}})
	if v := decode(t, post(s, "/v1/request", frame(string(b), ""))); v.Decision.Action != engine.ActionAllow {
		t.Errorf("%+v", v.Decision)
	}
	if e.Last.Load().Headers[0].Value != value {
		t.Error("the header changed")
	}
}

func TestResponse(t *testing.T) {
	resp := func(id, extra string) string {
		return fmt.Sprintf(`{"transaction":%q,"status":200,"proto":"HTTP/1.1","headers":[["Content-Type","text/html"]]%s}`, id, extra)
	}
	s, _ := newTest(t, Options{})

	id := open(t, s)
	if v := decode(t, post(s, "/v1/response", frame(resp(id, ""), "fine"))); v.Decision.Action != "allow" || v.RequestID != id {
		t.Errorf("clean response: %+v", v)
	}
	if w := post(s, "/v1/response", frame(resp(id, ""), "fine")); w.Code != 404 {
		t.Errorf("second use: %d, want 404", w.Code)
	}
	if w := post(s, "/v1/response", frame(resp("nope", ""), "")); w.Code != 404 {
		t.Errorf("unknown: %d, want 404", w.Code)
	}
	if v := decode(t, post(s, "/v1/response", frame(resp(open(t, s), ""), "a leak"))); v.Decision.Status != 403 {
		t.Errorf("leak: %+v", v)
	}
	if v := decode(t, post(s, "/v1/response", frame(resp(open(t, s), ""), "enginepanic"))); v.Decision.Status != 503 {
		t.Errorf("panic: %+v", v)
	}
	if w := post(s, "/v1/response", frame(resp(open(t, s), `,"discard":true`), "")); w.Code != 204 {
		t.Errorf("discard: %d", w.Code)
	}
	if n := s.store.len(); n != 0 {
		t.Errorf("%d transactions left", n)
	}
}

func TestResponseUsedOnceUnderRace(t *testing.T) {
	s, _ := newTest(t, Options{})
	id := open(t, s)
	b := frame(fmt.Sprintf(`{"transaction":%q,"status":200}`, id), "")
	var wg sync.WaitGroup
	codes := make(chan int, 20)
	for range 20 {
		wg.Go(func() { codes <- post(s, "/v1/response", b).Code })
	}
	wg.Wait()
	close(codes)
	ok := 0
	for c := range codes {
		if c == 200 {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d of 20 calls got the transaction", ok)
	}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("did not happen: " + what)
}

func TestTransactionsExpire(t *testing.T) {
	s, e := newTest(t, Options{TransactionTTL: 20 * time.Millisecond})
	id := open(t, s)
	eventually(t, "close on expiry", func() bool { return e.Closed.Load() == 1 })
	if w := post(s, "/v1/response", frame(fmt.Sprintf(`{"transaction":%q}`, id), "")); w.Code != 404 {
		t.Errorf("after expiry: %d, want 404", w.Code)
	}
}

func TestTransactionLimits(t *testing.T) {
	for name, o := range map[string]Options{
		"count": {MaxTransactions: 2},
		"bytes": {MaxTransactionBytes: 60}, // one request is 25 bytes
	} {
		t.Run(name, func(t *testing.T) {
			s, e := newTest(t, o)
			first := open(t, s)
			open(t, s)
			last := open(t, s)
			if s.store.len() != 2 || e.Closed.Load() != 1 {
				t.Errorf("%d open, %d closed; want 2, 1", s.store.len(), e.Closed.Load())
			}
			if s.store.take(first) != nil {
				t.Error("the oldest is still there")
			}
			got := s.store.take(last)
			if got == nil {
				t.Fatal("the newest is gone")
			}
			got.tx.Close()
		})
	}
}

func TestCloseClosesOpenTransactions(t *testing.T) {
	s, e := newTest(t, Options{})
	e.ClosePanics = true // must not stop the others from being closed
	open(t, s)
	open(t, s)
	s.Close()
	if e.Closed.Load() != 2 {
		t.Errorf("%d closed, want 2", e.Closed.Load())
	}
	v := decode(t, post(s, "/v1/request", frame(`{"method":"GET","uri":"/","expect_response":true}`, "")))
	if v.Transaction != "" {
		t.Error("a transaction was opened after Close")
	}
}

func TestPanicPolicyAllow(t *testing.T) {
	s, _ := newTest(t, Options{OnError: PolicyAllow})
	v := decode(t, post(s, "/v1/request", frame(`{"method":"GET","uri":"/enginepanic","expect_response":true}`, "")))
	if v.Decision.Action != "allow" || v.Transaction != "" || s.metrics.panics.Load() != 1 {
		t.Errorf("got %+v, %d panics", v, s.metrics.panics.Load())
	}
}

func TestForwardAuth(t *testing.T) {
	s, e := newTest(t, Options{MaxBody: 64})
	do := func(h map[string]string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/forwardauth", strings.NewReader(body))
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	base := map[string]string{
		"X-Forwarded-Method": "POST", "X-Forwarded-Uri": "/a?b=1", "X-Forwarded-Host": "shop.test", "X-Forwarded-Proto": "https",
		"X-Forwarded-Port": "443", "X-Forwarded-For": "203.0.113.9, ::ffff:192.0.2.7", "X-Real-Ip": "192.0.2.7", "X-Forwarded-Prefix": "/api", "Cookie": "a=b",
	}
	if w := do(base, "hello"); w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	got := e.Last.Load()
	if got.Method != "POST" || got.URI != "/a?b=1" || got.RemoteAddr != "192.0.2.7" || string(got.Body) != "hello" {
		t.Errorf("rebuilt %+v", got)
	}
	want := []engine.Header{{Name: "Host", Value: "shop.test"}, {Name: "Cookie", Value: "a=b"}, {Name: "X-Forwarded-Prefix", Value: "/api"}}
	if fmt.Sprint(got.Headers) != fmt.Sprint(want) {
		t.Errorf("headers %v, want %v", got.Headers, want)
	}

	w := do(base, "attack")
	if id := w.Header().Get("X-Request-Id"); w.Code != 403 || id == "" || !strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), "942100") {
		t.Errorf("block: %d %q", w.Code, w.Body)
	}
	if w := do(base, strings.Repeat("x", 65)); w.Code != 413 {
		t.Errorf("large body: %d, want 413", w.Code)
	}
	if w := do(nil, ""); w.Code != 400 {
		t.Errorf("no forwarded headers: %d, want 400", w.Code)
	}
}

func TestLastAddr(t *testing.T) {
	for _, tt := range []struct {
		in   []string
		want string
	}{
		{nil, ""}, {[]string{"1.2.3.4"}, "1.2.3.4"}, {[]string{"9.9.9.9", "1.1.1.1 , 2001:db8::1 "}, "2001:db8::1"},
		{[]string{"evil"}, ""}, {[]string{","}, ""},
	} {
		if got := lastAddr(tt.in); got != tt.want {
			t.Errorf("lastAddr(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestDecisionLog(t *testing.T) {
	var out syncBuffer
	s, _ := newTest(t, Options{DecisionLog: &out, LogMode: LogAll})
	open(t, s)
	head := `{"method":"POST","uri":"/login?password=hunter2","remote_addr":"192.0.2.1","headers":[["host","h.test"],["Authorization","Bearer attack-topsecret"]]}`
	v := decode(t, post(s, "/v1/request", frame(head, "card=4111 attack")))
	s.Close()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines: %s", len(lines), out.String())
	}
	for _, secret := range []string{"hunter2", "topsecret", "s3cret", "password"} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("the log contains %q: %s", secret, out.String())
		}
	}
	var e logEntry
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil {
		t.Fatal(err)
	}
	if e.ID != v.RequestID || e.Client != "192.0.2.1" || e.Host != "h.test" || e.Path != "/login" || e.Method != "POST" || e.Phase != "request" || e.Time.IsZero() || len(e.Decision.Matches) != 2 {
		t.Errorf("entry %+v", e)
	}
	if m := e.Decision.Matches[0]; m.Field != "REQUEST_BODY" || m.Value != "card=4111 attack" {
		t.Errorf("the match snippet is missing: %+v", m)
	}
	// The plugin's answer is separate from the log and keeps the values.
	if v.Decision.Matches[1].Value != "Bearer attack-topsecret" {
		t.Errorf("redaction changed the decision itself: %+v", v.Decision.Matches[1])
	}
}

func TestDecisionLogModes(t *testing.T) {
	allow := engine.Decision{Action: "allow"}
	match := engine.Decision{Action: "allow", Matches: []engine.Match{{RuleID: 1, Field: "ARGS:q", Value: "v"}}}
	block := engine.Decision{Action: "block"}
	for mode, want := range map[LogMode]int{LogAll: 4, LogMatched: 3, LogBlocked: 2, LogNone: 0} {
		var out syncBuffer
		var m metrics
		l := newDecisionLog(&out, mode, true, &m)
		for _, d := range []engine.Decision{allow, match, block} {
			l.write(logEntry{Decision: d})
		}
		l.write(logEntry{Decision: allow, Error: "engine panic"})
		l.close()
		if got := strings.Count(out.String(), "\n"); got != want {
			t.Errorf("%s: %d lines, want %d", mode, got, want)
		}
		if strings.Contains(out.String(), `"v"`) {
			t.Errorf("%s: value not redacted: %s", mode, out.String())
		}
	}
}

type stuckWriter struct{ release chan struct{} }

func (w stuckWriter) Write(p []byte) (int, error) { <-w.release; return len(p), nil }

func TestStuckLogDoesNotBlockRequests(t *testing.T) {
	w := stuckWriter{make(chan struct{})}
	defer close(w.release)
	var m metrics
	l := newDecisionLog(w, LogAll, false, &m)
	done := make(chan struct{})
	go func() {
		for range logQueue + 100 {
			l.write(logEntry{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("writing blocked")
	}
	if m.logDropped.Load() < 99 {
		t.Errorf("%d dropped", m.logDropped.Load())
	}
}

func TestLogLinesDoNotInterleave(t *testing.T) {
	var out syncBuffer
	s, _ := newTest(t, Options{DecisionLog: &out, LogMode: LogAll})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 50 {
				post(s, "/v1/request", frame(`{"method":"GET","uri":"/attack"}`, ""))
			}
		})
	}
	wg.Wait()
	s.Close()
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 800 {
		t.Errorf("%d lines, want 800", len(lines))
	}
	for _, l := range lines {
		if !json.Valid([]byte(l)) {
			t.Fatalf("broken line %q", l)
		}
	}
}

func TestMetrics(t *testing.T) {
	s, e := newTest(t, Options{})
	e.Exceeded = true
	open(t, s)
	post(s, "/v1/request", frame(`{"method":"GET","uri":"/attack"}`, ""))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, line := range []string{
		`thyreos_inspections_total{phase="request",action="allow"} 1`,
		`thyreos_inspections_total{phase="request",action="block"} 1`,
		`thyreos_inspection_duration_seconds_bucket{phase="request",le="+Inf"} 2`,
		`thyreos_inspection_duration_seconds_count{phase="request"} 2`,
		`thyreos_work_limit_exceeded_total{phase="request"} 2`,
		`thyreos_blocks_total{rule_id="949110"} 1`,
		`thyreos_blocked_matches_total{rule_id="942100"} 1`,
		`thyreos_open_transactions 1`,
	} {
		if !strings.Contains(w.Body.String(), "\n"+line+"\n") {
			t.Errorf("missing %s", line)
		}
	}
}

func TestRuleSeriesAreBounded(t *testing.T) {
	var m metrics
	for id := range maxRuleSeries + 50 {
		m.blocks.add(id)
	}
	m.blocks.add(1)
	if len(m.blocks.count) != maxRuleSeries || m.blocks.other != 50 || m.blocks.count[1] != 2 {
		t.Errorf("%d series, %d other, %d", len(m.blocks.count), m.blocks.other, m.blocks.count[1])
	}
}

func TestReload(t *testing.T) {
	s, old := newTest(t, Options{})
	id := open(t, s) // finishes on the old engine
	if err := s.Reload(func() (engine.Inspector, error) { return nil, errors.New("bad rule") }); err == nil {
		t.Error("a failed build was accepted")
	}
	if err := s.Reload(func() (engine.Inspector, error) { panic("boom") }); err == nil {
		t.Error("a panicking build was accepted")
	}
	post(s, "/v1/request", frame(`{"method":"GET","uri":"/1"}`, ""))
	if old.Last.Load().URI != "/1" {
		t.Error("the old engine is gone after a failed reload")
	}
	next := &fakeengine.Engine{}
	if err := s.Reload(func() (engine.Inspector, error) { return next, nil }); err != nil {
		t.Fatal(err)
	}
	post(s, "/v1/request", frame(`{"method":"GET","uri":"/2"}`, ""))
	if next.Last.Load() == nil || old.Last.Load().URI != "/1" {
		t.Error("the new engine is not in use")
	}
	decode(t, post(s, "/v1/response", frame(fmt.Sprintf(`{"transaction":%q}`, id), "")))
	if old.LastResp.Load() == nil || s.metrics.reloads.Load() != 1 || s.metrics.reloadFailures.Load() != 2 {
		t.Error("open transaction or counters are wrong after a reload")
	}
}

func TestServeAndShutdown(t *testing.T) {
	s, _ := newTest(t, Options{})
	s.HandleAdmin("GET /admin/extra", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "extra") }))
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	main, admin := listen(), listen()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, 5*time.Second, main, admin) }()
	get := func(l net.Listener, path string) int {
		r, err := http.Get("http://" + l.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		return r.StatusCode
	}
	for _, c := range []struct {
		l    net.Listener
		path string
		want int
	}{
		{main, "/healthz", 200}, {admin, "/admin/status", 200}, {admin, "/admin/extra", 200}, {admin, "/metrics", 200},
		{main, "/admin/status", 404}, {admin, "/forwardauth", 404},
	} {
		if got := get(c.l, c.path); got != c.want {
			t.Errorf("%s: %d, want %d", c.path, got, c.want)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no shutdown")
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(frame(`{"method":"GET","uri":"/","headers":[["a","b"],["a","YQ==","b64"]]}`, "body"))
	f.Add([]byte{255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		var h requestHead
		if readHead(r, &h) == nil {
			if body, _, err := readBody(r, 16); err != nil || len(body) > 16 {
				t.Fatalf("%d bytes, %v", len(body), err)
			}
		}
	})
}
