//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/naveenchander30/thyreos/internal/server"
	"github.com/naveenchander30/thyreos/internal/server/fakeengine"
)

const module = "github.com/naveenchander30/thyreos"

// stack is one Traefik with its own service and application.
type stack struct {
	web, secure string
	engine      *fakeengine.Engine
	client      *http.Client
	events      chan string // what /sse sends next
}

func TestTraefik(t *testing.T) {
	bin := os.Getenv("TRAEFIK_BIN")
	if bin == "" {
		bin = "../../bench/.run/bin/traefik"
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("no Traefik binary, set TRAEFIK_BIN: %v", err)
	}
	// Traefik has two interpreters, and they show different methods of the plugin's
	// ResponseWriter to the proxy. An administrator can choose either.
	for runtime, port := range map[string]int{"v1": 21010, "v2": 21020} {
		t.Run("yaegi "+runtime, func(t *testing.T) {
			t.Parallel()
			s := start(t, bin, runtime, port)
			if !t.Run("requests", s.requests) {
				return // nothing else can work
			}
			t.Run("bodies", s.bodies)
			t.Run("responses", s.responses)
			t.Run("server-sent events", s.serverSentEvents)
			t.Run("upgrade", s.upgrade)
			t.Run("trailers", s.trailers)
			t.Run("service down", s.serviceDown)
			t.Run("ForwardAuth", s.forwardAuth)
			t.Run("parallel", s.parallel)
		})
	}
}

func listen(t *testing.T, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func start(t *testing.T, bin, runtime string, port int) *stack {
	addr := func(i int) string { return fmt.Sprintf("127.0.0.1:%d", port+i) }
	s := &stack{web: "http://" + addr(0), secure: "https://" + addr(1), engine: &fakeengine.Engine{}, events: make(chan string)}

	srv, err := server.New(s.engine, server.Options{MaxBody: 2 << 20, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	service := listen(t, addr(2))
	go func() { served <- srv.Serve(ctx, 5*time.Second, service, nil) }()
	app := &http.Server{Handler: s.app()}
	go app.Serve(listen(t, addr(3)))

	dir := t.TempDir()
	install(t, filepath.Join(dir, "plugins-local", "src", filepath.FromSlash(module)))
	write(t, filepath.Join(dir, "traefik.yml"), fmt.Sprintf(staticConfig, addr(0), addr(1), runtime))
	write(t, filepath.Join(dir, "dynamic.yml"), strings.NewReplacer("SERVICE", addr(2), "APP", addr(3)).Replace(dynamicConfig))
	out := &lockedBuffer{}
	cmd := exec.Command(bin, "--configFile=traefik.yml")
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	tr := &http.Transport{DisableCompression: true, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	s.client = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		_ = cmd.Process.Kill()
		<-exited
		_ = app.Close()
		stop()
		if err := <-served; err != nil {
			t.Error(err)
		}
		srv.Close()
		if o, c, d := s.engine.Opened.Load(), s.engine.Closed.Load(), s.engine.DoubleClose.Load(); o != c || d != 0 {
			t.Errorf("transactions: %d opened, %d closed, %d closed twice", o, c, d)
		}
		if t.Failed() {
			t.Logf("Traefik's output:\n%s", out)
		}
	})
	for end := time.Now().Add(40 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		select {
		case <-exited:
			t.Fatal("Traefik ended")
		default:
		}
		if resp, err := s.client.Get(s.web + "/ready"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return s
			}
		}
		if time.Now().After(end) {
			t.Fatal("Traefik did not come up")
		}
	}
}

// install copies the plugin as Traefik expects a local one.
func install(t *testing.T, dst string) {
	files, err := filepath.Glob("../../plugin/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no plugin sources: %v", err)
	}
	for _, f := range append(files, "../../.traefik.yml", "../../go.mod") {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel("../..", f)
		write(t, filepath.Join(dst, rel), string(b))
	}
}

func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

const staticConfig = `
global: {checkNewVersion: false, sendAnonymousUsage: false}
entryPoints:
  web:
    address: %q
    http: {encodeQuerySemicolons: true}
  secure:
    address: %q
    http: {encodeQuerySemicolons: true, tls: {}}
providers: {file: {filename: dynamic.yml}}
experimental:
  abortOnPluginFailure: true
  defaultRuntimeVersion: %s
  localPlugins: {thyreos: {moduleName: github.com/naveenchander30/thyreos}}
log: {level: INFO}
`

const dynamicConfig = `
http:
  routers:
    ready: {rule: "Path(` + "`/ready`" + `)", service: app}
    full: {rule: "Host(` + "`full.test`" + `)", middlewares: [full], service: app}
    partial: {rule: "Host(` + "`partial.test`" + `)", middlewares: [partial], service: app}
    closed: {rule: "Host(` + "`closed.test`" + `)", middlewares: [closed], service: app}
    open: {rule: "Host(` + "`open.test`" + `)", middlewares: [open], service: app}
    forward: {rule: "Host(` + "`forward.test`" + `)", middlewares: [forward], service: app}
  middlewares:
    full: {plugin: {thyreos: {serviceURL: "http://SERVICE", inspectResponses: true, maxResponseBody: 65536}}}
    partial: {plugin: {thyreos: {serviceURL: "http://SERVICE", bodyLimitAction: partial}}}
    closed: {plugin: {thyreos: {serviceURL: "http://127.0.0.1:21009"}}}
    open: {plugin: {thyreos: {serviceURL: "http://127.0.0.1:21009", failureMode: open, inspectResponses: true}}}
    forward:
      forwardAuth:
        address: "http://SERVICE/forwardauth"
        forwardBody: true
        maxBodySize: 1048576
        preserveRequestMethod: true
        trustForwardHeader: false
  services:
    app: {loadBalancer: {servers: [{url: "http://APP"}]}}
`

func (s *stack) app() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ready", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Seen-Length", fmt.Sprint(r.ContentLength))
		b, _ := io.ReadAll(r.Body) // first: net/http stops reading once an answer is under way
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/say", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", q.Get("type"))
		w.Header().Set("Set-Cookie", "app=1")
		text := strings.Repeat("0123456789", 1<<uint(len(q.Get("size")))) + q.Get("text")
		if q.Get("size") == "" {
			text = q.Get("text")
		}
		if q.Has("gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = io.WriteString(z, text)
			_ = z.Close()
			return
		}
		_, _ = io.WriteString(w, text)
	})
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(pattern(5 << 20))
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		for e := range s.events {
			_, _ = io.WriteString(w, e)
			w.(http.Flusher).Flush()
			if strings.Contains(e, "last") {
				return
			}
		}
	})
	mux.HandleFunc("/upgrade", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			http.Error(w, "nothing to upgrade to", http.StatusUpgradeRequired)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		for {
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "echo "+line)
		}
	})
	mux.HandleFunc("/trailers", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", r.URL.Query().Get("type"))
		w.Header().Set("Trailer", "X-Sum")
		_, _ = io.WriteString(w, "hello")
		w.Header().Set("X-Sum", "42")
	})
	mux.HandleFunc("/304", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Etag", `"1"`)
		w.WriteHeader(304)
	})
	return mux
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a' + byte(i%23+i>>16%3)%26
	}
	return b
}

func (s *stack) do(t *testing.T, method, host, url string, body io.Reader, headers ...string) (*http.Response, []byte) {
	t.Helper()
	r, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = host
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	resp, err := s.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp, b
}

func blockedWith(t *testing.T, what string, status int, resp *http.Response, body []byte) {
	t.Helper()
	id := resp.Header.Get("X-Request-Id")
	if resp.StatusCode != status || id == "" || string(body) != "Request blocked.\nRequest ID: "+id+"\n" {
		t.Errorf("%s: got %d %q, want a block with %d", what, resp.StatusCode, body[:min(len(body), 200)], status)
	}
}

func (s *stack) requests(t *testing.T) {
	for _, base := range []string{s.web, s.secure} {
		resp, body := s.do(t, "POST", "full.test", base+"/echo?a=1;b=2", strings.NewReader("hello"), "X-Test", "caf\xe9")
		if resp.StatusCode != 200 || string(body) != "hello" || resp.Header.Get("X-Seen-Length") != "5" {
			t.Errorf("allowed: %d %q", resp.StatusCode, body)
		}
		seen := s.engine.Last.Load()
		if seen == nil {
			t.Fatal("the engine saw nothing")
		}
		if seen.URI != "/echo?a=1%3Bb=2" || string(seen.Body) != "hello" || seen.RemoteAddr != "127.0.0.1" || seen.Headers[0].Value != "full.test" ||
			!strings.Contains(fmt.Sprint(seen.Headers), "caf\xe9") || seen.Proto != resp.Proto {
			t.Errorf("the engine saw %+v", seen)
		}
		resp, body = s.do(t, "GET", "full.test", base+"/echo?q=attack", nil)
		blockedWith(t, "attack in the query", 403, resp, body)
		resp, body = s.do(t, "POST", "full.test", base+"/echo", strings.NewReader("an attack"))
		blockedWith(t, "attack in the body", 403, resp, body)
	}
	resp, body := s.do(t, "GET", "full.test", s.web+"/enginepanic", nil)
	blockedWith(t, "engine panic", 503, resp, body)
}

func (s *stack) bodies(t *testing.T) {
	big, huge := pattern(900<<10), pattern(3<<20)
	resp, body := s.do(t, "POST", "full.test", s.web+"/echo", bytes.NewReader(big))
	if resp.StatusCode != 200 || !bytes.Equal(body, big) || !bytes.Equal(s.engine.Last.Load().Body, big) {
		t.Errorf("900 KiB: %d, %d bytes back", resp.StatusCode, len(body))
	}
	resp, body = s.do(t, "POST", "full.test", s.web+"/echo", io.MultiReader(bytes.NewReader(big)))
	if resp.StatusCode != 200 || !bytes.Equal(body, big) || resp.Header.Get("X-Seen-Length") != "-1" {
		t.Errorf("900 KiB chunked: %d, %d bytes back, length %s", resp.StatusCode, len(body), resp.Header.Get("X-Seen-Length"))
	}
	resp, body = s.do(t, "POST", "partial.test", s.web+"/echo", bytes.NewReader(huge))
	if resp.StatusCode != 200 || !bytes.Equal(body, huge) || len(s.engine.Last.Load().Body) != 1<<20 {
		t.Errorf("3 MiB, partial: %d, %d bytes back", resp.StatusCode, len(body))
	}
	// Expect: 100-continue keeps the client from sending a body nobody reads.
	resp, body = s.do(t, "POST", "full.test", s.web+"/echo", bytes.NewReader(huge), "Expect", "100-continue")
	blockedWith(t, "3 MiB", 413, resp, body)
}

func (s *stack) responses(t *testing.T) {
	say := s.web + "/say?type="
	resp, body := s.do(t, "GET", "full.test", say+"text/html&text=hello", nil)
	if resp.StatusCode != 200 || string(body) != "hello" || resp.Header.Get("Set-Cookie") == "" {
		t.Errorf("clean: %d %q", resp.StatusCode, body)
	}
	for _, q := range []string{"text/html&text=a+leak", "application/json&text=a+leak&gzip", "text/plain&size=xxxx&text=leak"} {
		resp, body = s.do(t, "GET", "full.test", say+q, nil, "Accept-Encoding", "br, gzip")
		blockedWith(t, q, 403, resp, body)
		if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Content-Encoding") != "" {
			t.Errorf("%s: headers of the application remain: %v", q, resp.Header)
		}
	}
	if resp, body = s.do(t, "GET", "full.test", say+"image/png&text=a+leak", nil); resp.StatusCode != 200 || string(body) != "a leak" {
		t.Errorf("other type: %d %q", resp.StatusCode, body)
	}
	resp, body = s.do(t, "GET", "full.test", say+"text/html&text=hello&gzip", nil, "Accept-Encoding", "gzip")
	z, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("gzip: %v, %v", err, resp.Header)
	}
	if plain, _ := io.ReadAll(z); string(plain) != "hello" {
		t.Errorf("gzip: %q", plain)
	}
	if resp, body = s.do(t, "GET", "full.test", s.web+"/large", nil); resp.StatusCode != 200 || !bytes.Equal(body, pattern(5<<20)) {
		t.Errorf("5 MiB: %d, %d bytes", resp.StatusCode, len(body))
	}
	if n := len(s.engine.LastResp.Load().Body); n != 65536 {
		t.Errorf("%d bytes of a large response inspected, want 65536", n)
	}
	if resp, _ = s.do(t, "HEAD", "full.test", say+"text/html&text=hello", nil); resp.StatusCode != 200 || resp.ContentLength != 5 {
		t.Errorf("HEAD: %d, length %d", resp.StatusCode, resp.ContentLength)
	}
	if resp, _ = s.do(t, "GET", "full.test", s.web+"/304", nil); resp.StatusCode != 304 || resp.Header.Get("Etag") == "" {
		t.Errorf("304: %d %v", resp.StatusCode, resp.Header)
	}
}

func (s *stack) serverSentEvents(t *testing.T) {
	for _, base := range []string{s.web, s.secure} {
		r, _ := http.NewRequest("GET", base+"/sse", nil)
		r.Host = "full.test"
		resp, err := s.client.Do(r) // the headers arrive although no event exists yet
		if err != nil {
			t.Fatal(err)
		}
		in := bufio.NewReader(resp.Body)
		for _, e := range []string{"data: 1\n", "data: 2\n", "data: last\n"} {
			s.events <- e // the next one is only sent after this one arrived
			if got, err := in.ReadString('\n'); got != e {
				t.Errorf("got %q, %v; want %q", got, err, e)
			}
		}
		resp.Body.Close()
	}
}

func (s *stack) upgrade(t *testing.T) {
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.web, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(conn, "GET /upgrade HTTP/1.1\r\nHost: full.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	in := bufio.NewReader(conn)
	resp, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Upgrade") != "websocket" {
		t.Fatalf("got %d %v", resp.StatusCode, resp.Header)
	}
	for _, m := range []string{"one\n", "two\n"} {
		fmt.Fprint(conn, m)
		if got, err := in.ReadString('\n'); got != "echo "+m {
			t.Errorf("got %q, %v", got, err)
		}
	}
	// An upgrade request with an ordinary answer must not escape inspection.
	resp, body := s.do(t, "GET", "full.test", s.web+"/say?type=text/html&text=leak", nil, "Connection", "Upgrade", "Upgrade", "websocket")
	blockedWith(t, "leak after an upgrade request", 403, resp, body)

	// Any other protocol would be a tunnel around the inspection. This application would agree to it;
	// the plugin has to take the request for it away.
	other, err := net.Dial("tcp", strings.TrimPrefix(s.web, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_ = other.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(other, "GET /upgrade HTTP/1.1\r\nHost: full.test\r\nConnection: Upgrade\r\nUpgrade: x-tunnel\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(other), nil); err == nil && resp.StatusCode == 101 {
		t.Error("a tunnel with an unknown protocol was opened")
	}
}

func (s *stack) trailers(t *testing.T) {
	for _, base := range []string{s.web, s.secure} {
		for _, kind := range []string{"text/html", "image/png"} {
			resp, body := s.do(t, "GET", "full.test", base+"/trailers?type="+kind, nil)
			if string(body) != "hello" || resp.Trailer.Get("X-Sum") != "42" || resp.Header.Get("X-Sum") != "" {
				t.Errorf("%s %s: %q, trailer %v, header %v", base, kind, body, resp.Trailer, resp.Header)
			}
		}
	}
}

func (s *stack) serviceDown(t *testing.T) {
	resp, body := s.do(t, "POST", "closed.test", s.web+"/echo", strings.NewReader("hello"))
	blockedWith(t, "fail closed", 503, resp, body)
	if resp, body = s.do(t, "POST", "open.test", s.web+"/echo", strings.NewReader("hello")); resp.StatusCode != 200 || string(body) != "hello" {
		t.Errorf("fail open: %d %q", resp.StatusCode, body)
	}
}

func (s *stack) forwardAuth(t *testing.T) {
	resp, body := s.do(t, "PUT", "forward.test", s.web+"/echo?a=1;b=2", strings.NewReader("hello"), "X-Forwarded-For", "203.0.113.1")
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Errorf("allowed: %d %q", resp.StatusCode, body)
	}
	if seen := s.engine.Last.Load(); seen.Method != "PUT" || seen.URI != "/echo?a=1%3Bb=2" || string(seen.Body) != "hello" || seen.RemoteAddr != "127.0.0.1" ||
		seen.Headers[0].Value != "forward.test" || strings.Contains(fmt.Sprint(seen.Headers), "X-Forwarded") {
		t.Errorf("the engine saw %+v", seen)
	}
	resp, body = s.do(t, "POST", "forward.test", s.web+"/echo", strings.NewReader("attack"))
	blockedWith(t, "attack", 403, resp, body)
}

func (s *stack) parallel(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for j := range 25 {
				text := fmt.Sprintf("answer-%d-%d", i, j)
				r, _ := http.NewRequest("GET", s.web+"/say?type=text/html&text="+text, nil)
				r.Host = "full.test"
				resp, err := s.client.Do(r)
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 || string(b) != text {
					t.Errorf("got %d %q, want %q", resp.StatusCode, b, text)
				}
			}
		})
	}
	wg.Wait()
}
