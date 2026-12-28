package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/server/fakeengine"
)

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfig(t *testing.T) {
	p := writeFile(t, "thyreos.yml", `
mode: detect
paranoia_level: 2
rules: {before_crs: [a.conf], after_crs: [/abs/b.conf]}
disabled_rules: [942190]
transactions: {ttl: 90s}
graphql: {mode: score}
`)
	cfg, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != engine.Detect || cfg.ParanoiaLevel != 2 || cfg.InboundThreshold != 5 || cfg.Transactions.TTL != 90*time.Second || cfg.Transactions.Max != 10_000 ||
		cfg.GraphQL.Mode != FindingScore || cfg.GraphQL.MaxDepth != 15 {
		t.Errorf("got %+v", cfg)
	}
	if got := cfg.Rules.BeforeCRS[0]; got != filepath.Join(filepath.Dir(p), "a.conf") {
		t.Errorf("relative path became %q", got)
	}
	if cfg.Rules.AfterCRS[0] != "/abs/b.conf" {
		t.Errorf("absolute path became %q", cfg.Rules.AfterCRS[0])
	}
}

func TestConfigErrors(t *testing.T) {
	for _, tt := range []struct{ name, yaml, want string }{
		{"unknown key", "paranoia: 2", "paranoia"},
		{"unknown nested key", "log: {colour: red}", "colour"},
		{"wrong type", "paranoia_level: high", "paranoia_level|high"},
		{"two documents", "mode: block\n---\nmode: off", "one YAML document"},
		{"bad mode", "mode: on", "mode"},
		{"level", "paranoia_level: 5", "paranoia_level"},
		{"detection below blocking", "paranoia_level: 3\ndetection_paranoia_level: 2", "detection_paranoia_level"},
		{"threshold", "inbound_threshold: 0", "inbound_threshold"},
		{"body limit", "max_body: 0", "max_body"},
		{"limit action", "body_limit_action: allow", "body_limit_action"},
		{"listen", "listen: 9500", "listen"},
		{"missing rule file", "rules: {after_crs: [nope.conf]}", "nope.conf"},
		{"learn without file", "learn: {enabled: true}", "learn.file"},
		{"log", "log: {decisions: some}", "log.decisions"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadConfig(writeFile(t, "c.yml", tt.yaml))
			if err == nil {
				err = cfg.validate()
			}
			if err == nil || !regexp.MustCompile(tt.want).MatchString(err.Error()) {
				t.Errorf("error %v, want one about %s", err, tt.want)
			}
		})
	}
	cfg := defaultConfig()
	if err := cfg.validate(); err != nil || cfg.DetectionParanoiaLevel != 1 {
		t.Errorf("defaults: %v, %+v", err, cfg)
	}
	if cfg, err := loadConfig(writeFile(t, "empty.yml", "# nothing\n")); err != nil || cfg.validate() != nil {
		t.Errorf("empty file: %v", err)
	}
}

func fake(e *fakeengine.Engine) func(Config) (engine.Inspector, error) {
	return func(Config) (engine.Inspector, error) { return e, nil }
}

func TestCheckAndExitCodes(t *testing.T) {
	good := writeFile(t, "good.yml", "mode: detect")
	bad := writeFile(t, "bad.yml", "mode: maybe")
	var out bytes.Buffer
	if err := runCheck([]string{"-config", good}, &out, io.Discard, fake(&fakeengine.Engine{})); err != nil || !strings.HasPrefix(out.String(), "ok: mode detect") {
		t.Errorf("good config: %v, %q", err, out.String())
	}
	for _, tt := range []struct {
		args []string
		want int
	}{
		{nil, 2}, {[]string{"help"}, 0}, {[]string{"nope"}, 2}, {[]string{"check", "-h"}, 0}, {[]string{"check", "-bogus"}, 2},
		{[]string{"check", "extra"}, 2}, {[]string{"check", "-config", bad}, 1}, {[]string{"check", "-config", "/does/not/exist"}, 1},
	} {
		if got := run(tt.args, strings.NewReader(""), io.Discard, io.Discard); got != tt.want {
			t.Errorf("run(%q) = %d, want %d", tt.args, got, tt.want)
		}
	}
}

func TestParseRaw(t *testing.T) {
	for _, tt := range []struct{ name, raw, method, uri, proto, headers, body string }{
		{"CRLF", "POST /a?b=c HTTP/1.0\r\nHost: x\r\nX-A:  1 \r\n\r\nbody", "POST", "/a?b=c", "HTTP/1.0", "[{Host x} {X-A 1}]", "body"},
		{"LF, body cut at Content-Length", "POST / HTTP/1.1\nContent-Length: 4\n\nbody\n", "POST", "/", "HTTP/1.1", "[{Content-Length 4}]", "body"},
		{"no version, no headers", "GET /", "GET", "/", "HTTP/1.1", "[]", ""},
		{"space in the path", "GET /a b HTTP/1.1\n\n", "GET", "/a b", "HTTP/1.1", "[]", ""},
		{"folded header", "GET / HTTP/1.1\nX: a\n  b\n\n", "GET", "/", "HTTP/1.1", "[{X a b}]", ""},
		{"chunked", "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "POST", "/", "HTTP/1.1", "[{Transfer-Encoding chunked}]", "abc"},
		{"blank lines in the body", "POST / HTTP/1.1\n\n\n\nx", "POST", "/", "HTTP/1.1", "[]", "\n\nx"},
	} {
		r, err := parseRaw([]byte(tt.raw))
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if r.Method != tt.method || r.URI != tt.uri || r.Proto != tt.proto || fmt.Sprint(r.Headers) != tt.headers || string(r.Body) != tt.body {
			t.Errorf("%s: got %+v body %q", tt.name, r, r.Body)
		}
	}
	for _, raw := range []string{"", "\n\n", "GET", "GET  HTTP/1.1\n", "GET / HTTP/1.1\nno colon\n"} {
		if _, err := parseRaw([]byte(raw)); err == nil {
			t.Errorf("parseRaw(%q) succeeded", raw)
		}
	}
}

func TestExplain(t *testing.T) {
	e := &fakeengine.Engine{}
	var out bytes.Buffer
	raw := "POST /login HTTP/1.1\nHost: x\n\nname=\x1b[31mattack"
	if err := runExplain([]string{"-remote-addr", "192.0.2.5"}, strings.NewReader(raw), &out, io.Discard, fake(e)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BLOCK with status 403", "Score:    5, blocks from 5", "942100", "REQUEST_BODY", `"name=\x1b[31mattack"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Error("a control character of the request reached the terminal")
	}
	if e.Last.Load().RemoteAddr != "192.0.2.5" || e.Closed.Load() != 1 {
		t.Error("client address or Close is missing")
	}
	out.Reset()
	if err := runExplain(nil, strings.NewReader("GET / HTTP/1.1\n\n"), &out, io.Discard, fake(e)); err != nil || !strings.Contains(out.String(), "ALLOW") || !strings.Contains(out.String(), "No rule matched") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func FuzzParseRaw(f *testing.F) {
	f.Add([]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if r, err := parseRaw(raw); err == nil {
			if err := printDecision(io.Discard, r, engine.Decision{Reason: string(raw)}); err != nil {
				t.Fatal(err)
			}
		}
	})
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

func TestServeReloadAndStop(t *testing.T) {
	conf := writeFile(t, "c.yml", "listen: 127.0.0.1:0\nadmin_listen: ''\nlog: {file: decisions.log}\n")
	logPath := filepath.Join(filepath.Dir(conf), "decisions.log")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hup := make(chan os.Signal, 1)
	var stderr lockedBuffer
	first, second := &fakeengine.Engine{}, &fakeengine.Engine{}
	builds := 0
	build := func(c Config) (engine.Inspector, error) {
		builds++
		switch builds {
		case 1:
			return first, nil
		case 2:
			return nil, errors.New("rule 7 is broken")
		}
		if c.ParanoiaLevel != 3 {
			return nil, fmt.Errorf("the changed file was not read: %d", c.ParanoiaLevel)
		}
		return second, nil
	}
	done := make(chan error, 1)
	go func() { done <- runServer(ctx, hup, []string{"-config", conf}, io.Discard, &stderr, build) }()
	waitFor := func(text string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !strings.Contains(stderr.String(), text); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("no %q in:\n%s", text, stderr.String())
			}
		}
	}
	waitFor("msg=ready")
	addr := regexp.MustCompile(`listen=(\S+)`).FindStringSubmatch(stderr.String())[1]
	call := func(uri string) {
		t.Helper()
		r, _ := http.NewRequest("GET", "http://"+addr+"/forwardauth", nil)
		r.Header.Set("X-Forwarded-Method", "GET")
		r.Header.Set("X-Forwarded-Uri", uri)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	hup <- syscall.SIGHUP
	waitFor("rule 7 is broken")
	call("/attack1")
	if first.Last.Load() == nil {
		t.Fatal("the first engine is not in use after a failed reload")
	}

	if err := os.WriteFile(conf, []byte("listen: 127.0.0.1:0\nadmin_listen: ''\nparanoia_level: 3\nmax_body: 5\nlog: {file: decisions.log}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hup <- syscall.SIGHUP
	waitFor("rules reloaded")
	waitFor("only change with a restart")
	call("/attack2")
	if second.Last.Load() == nil {
		t.Error("the second engine is not in use after the reload")
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	b, _ := os.ReadFile(logPath)
	if n := bytes.Count(b, []byte("\n")); n != 2 {
		t.Errorf("%d log lines, want 2: %s", n, b)
	}
}

// The example must stay valid and must state the defaults it claims.
func TestExampleConfig(t *testing.T) {
	cfg, err := loadConfig("../../deploy/thyreos/thyreos.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	want := defaultConfig()
	_ = want.validate()
	want.Listen, want.AdminListen = cfg.Listen, cfg.AdminListen
	if len(cfg.Rules.BeforeCRS)+len(cfg.Rules.AfterCRS)+len(cfg.DisabledRules) != 0 {
		t.Error("the example has rules")
	}
	cfg.Rules, cfg.DisabledRules = want.Rules, want.DisabledRules // empty instead of nil
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("example %+v\ndefaults %+v", cfg, want)
	}
}
