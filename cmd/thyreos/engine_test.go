package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/naveenchander30/thyreos/engine"
)

// judge compiles the whole rule set, which takes a minute under the race detector. It uses one
// goroutine, so there is nothing to find; package engine has the concurrent tests.
func judge(t *testing.T, cfg Config, reqs ...*engine.Request) []engine.Decision {
	t.Helper()
	if raceEnabled {
		t.Skip("one goroutine")
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	e, err := buildEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out []engine.Decision
	for _, r := range reqs {
		tx, d := e.Begin(r)
		tx.Close()
		out = append(out, d)
	}
	return out
}

func request(method, uri, contentType, body string) *engine.Request {
	r := &engine.Request{Method: method, URI: uri, Proto: "HTTP/1.1", RemoteAddr: "192.0.2.7", Body: []byte(body),
		Headers: []engine.Header{{Name: "Host", Value: "shop.example.test"}, {Name: "User-Agent", Value: "Mozilla/5.0"}, {Name: "Accept", Value: "*/*"}}}
	if body != "" {
		r.Headers = append(r.Headers, engine.Header{Name: "Content-Type", Value: contentType}, engine.Header{Name: "Content-Length", Value: fmt.Sprint(len(body))})
	}
	return r
}

func has(d engine.Decision, id int) bool {
	for _, m := range d.Matches {
		if m.RuleID == id {
			return true
		}
	}
	return false
}

func TestGraphQL(t *testing.T) {
	ordinary := request("POST", "/graphql", "application/json", `{"query":"{ user(id:1) { name __typename } }"}`)
	attack := request("POST", "/graphql", "application/json", `{"query":"{ user(id:\"1' OR '1'='1\") { name } }"}`)
	variable := request("POST", "/graphql", "application/json", `{"query":"query($q:String){ find(q:$q) { name } }","variables":{"q":"<script>alert(1)</script>"}}`)
	deep := request("POST", "/graphql", "application/json", `{"query":"{`+strings.Repeat("a{", 20)+"b"+strings.Repeat("}", 20)+`}"}`)

	cfg := defaultConfig()
	d := judge(t, cfg, ordinary, attack, variable, deep)
	if d[0].Action != engine.ActionAllow {
		t.Errorf("an ordinary query was blocked: %+v", d[0])
	}
	if d[1].Action != engine.ActionBlock || d[2].Action != engine.ActionBlock {
		t.Errorf("attacks inside GraphQL passed: %+v\n%+v", d[1], d[2])
	}
	if d[1].Action == engine.ActionBlock && d[1].Matches[0].Origin != "graphql" {
		t.Errorf("the explanation does not name GraphQL: %+v", d[1].Matches[0])
	}
	if d[3].Action != engine.ActionAllow || !has(d[3], 9600005) {
		t.Errorf("detect mode: a deep query must be reported and pass: %+v", d[3])
	}
	cfg.GraphQL.Mode = FindingScore
	if d := judge(t, cfg, deep); d[0].Action != engine.ActionBlock {
		t.Errorf("score mode: a deep query passed: %+v", d[0])
	}
	cfg.GraphQL.Mode = FindingOff
	if d := judge(t, cfg, ordinary); d[0].Action != engine.ActionBlock {
		t.Errorf("without GraphQL support the rule set is known to block this: %+v", d[0])
	}
}

func TestOpenAPI(t *testing.T) {
	cfg := defaultConfig()
	cfg.OpenAPI.Action = FindingScore
	cfg.OpenAPI.File = writeFile(t, "api.yml", `
openapi: 3.0.3
info: {title: t, version: "1"}
paths:
  /users/{id}:
    get:
      parameters: [{name: id, in: path, required: true, schema: {type: integer}}]
      responses: {"200": {description: ok}}
`)
	d := judge(t, cfg, request("GET", "/users/7", "", ""), request("GET", "/users/seven", "", ""), request("DELETE", "/users/7", "", ""))
	if d[0].Action != engine.ActionAllow || len(d[0].Matches) != 0 {
		t.Errorf("a valid request: %+v", d[0])
	}
	if d[1].Action != engine.ActionBlock || !has(d[1], 9610003) {
		t.Errorf("a wrong type: %+v", d[1])
	}
	if d[2].Action != engine.ActionBlock {
		t.Errorf("an unknown method: %+v", d[2])
	}
}

func TestOwnRules(t *testing.T) {
	cfg := defaultConfig()
	dir := t.TempDir()
	before := filepath.Join(dir, "my rules.conf")
	writeAt(t, before, `SecRule ARGS "@pmFromFile words.data" "id:10001,phase:2,deny,status:429,log,msg:'my word'"`)
	writeAt(t, filepath.Join(dir, "words.data"), "aardvark\n")
	cfg.Rules.BeforeCRS = []string{before}
	attack := request("GET", "/?q=<script>alert(1)</script>", "", "")
	d := judge(t, cfg, request("GET", "/?q=an+aardvark", "", ""), attack)
	if d[0].Status != 429 || d[0].RuleID != 10001 {
		t.Errorf("own rule: %+v", d[0])
	}
	for _, m := range d[1].Matches {
		if m.RuleID != 949110 {
			cfg.DisabledRules = append(cfg.DisabledRules, m.RuleID)
		}
	}
	if d := judge(t, cfg, attack); d[0].Action != engine.ActionAllow || len(d[0].Matches) != 0 {
		t.Errorf("disabled rules %v still match: %+v", cfg.DisabledRules, d[0])
	}
}

func TestLearning(t *testing.T) {
	file := filepath.Join(t.TempDir(), "profiles.json")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	l, err := openLearning(file, logger)
	if err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.learned = l
	reqs := []*engine.Request{request("GET", "/users?id=1'+OR+'1'='1", "", "")}
	for i := range 6 {
		r := request("GET", "/users?id=7", "", "")
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d", i)
		reqs = append(reqs, r)
	}
	judge(t, cfg, reqs...)
	if s := l.learner.Stats(); s.Seen != 7 || s.Blocked != 1 || s.Learned == 0 {
		t.Errorf("stats %+v", s)
	}
	l.save()
	again, err := openLearning(file, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := again.learner.Stats().Endpoints, l.learner.Stats().Endpoints; got != want || want == 0 {
		t.Errorf("%d endpoints after loading, want %d", got, want)
	}
	for _, path := range []string{"stats", "suggestions", "openapi"} {
		w := httptest.NewRecorder()
		l.handler().ServeHTTP(w, httptest.NewRequest("GET", "/admin/learn/"+path, nil))
		if w.Code != 200 || path != "openapi" && !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func writeAt(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
