package engine

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/naveenchander30/thyreos/internal/fields"
)

func newEngine(t testing.TB, cfg Config) *Engine {
	t.Helper()
	if cfg.Files == nil {
		cfg.Files = CRSFiles
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func get(uri string, headers ...string) *Request {
	r := &Request{Method: "GET", URI: uri, Proto: "HTTP/1.1", RemoteAddr: "192.0.2.1:1234",
		Headers: []Header{{Name: "Host", Value: "example.test"}}}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Headers = append(r.Headers, Header{Name: headers[i], Value: headers[i+1]})
	}
	return r
}

func post(contentType, body string) *Request {
	r := get("/", "Content-Type", contentType, "Content-Length", fmt.Sprint(len(body)))
	r.Method, r.Body = "POST", []byte(body)
	return r
}

func ids(ms []Match) []int {
	out := []int{}
	for _, m := range ms {
		out = append(out, m.RuleID)
	}
	return out
}

// Each case lists the rules that must report, in order.
func TestRules(t *testing.T) {
	const phase2 = `phase:2,pass,log`
	cases := []struct {
		name, rules string
		req         *Request
		want        []int
	}{
		{"selector ignores case", `SecRule ARGS:Q "@rx x" "id:1,` + phase2 + `"`, get("/?q=x"), []int{1}},
		{"other argument", `SecRule ARGS:q "@rx x" "id:1,` + phase2 + `"`, get("/?r=x"), nil},
		{"exclusion", `SecRule ARGS|!ARGS:q "@rx x" "id:1,` + phase2 + `"`, get("/?q=x"), nil},
		{"exclusion leaves others", `SecRule ARGS|!ARGS:q "@rx x" "id:1,` + phase2 + `"`, get("/?q=x&r=x"), []int{1}},
		{"regex selector", `SecRule ARGS:/^a/ "@rx x" "id:1,` + phase2 + `"`, get("/?ab=x"), []int{1}},
		{"count", `SecRule &ARGS "@eq 2" "id:1,` + phase2 + `"`, get("/?a=1&b=2"), []int{1}},
		{"count of nothing", `SecRule &REQUEST_HEADERS:X-None "@eq 0" "id:1,` + phase2 + `"`, get("/"), []int{1}},
		{"negated operator", `SecRule ARGS "!@rx ^[0-9]+$" "id:1,` + phase2 + `"`, get("/?a=1&b=x"), []int{1}},
		{"negated operator needs a value", `SecRule ARGS "!@rx ^[0-9]+$" "id:1,` + phase2 + `"`, get("/"), nil},
		{"chain needs every link", `
			SecRule ARGS:a "@rx x" "id:1,` + phase2 + `,chain"
			SecRule ARGS:b "@rx y" ""`, get("/?a=x&b=x"), nil},
		{"chain", `
			SecRule ARGS:a "@rx x" "id:1,` + phase2 + `,chain"
			SecRule ARGS:b "@rx y" ""`, get("/?a=x&b=y"), []int{1}},
		{"actions of the first link run even if the second fails", `
			SecRule ARGS:a "@rx x" "id:1,` + phase2 + `,setvar:tx.n=+2,chain"
			SecRule ARGS:b "@rx y" ""
			SecRule TX:n "@eq 2" "id:2,` + phase2 + `"`, get("/?a=x"), []int{2}},
		{"setvar once per matching value", `
			SecRule ARGS "@rx x" "id:1,phase:2,pass,nolog,setvar:tx.n=+5"
			SecRule TX:n "@eq 15" "id:2,` + phase2 + `"`, get("/?a=x&b=x&c=y&d=x"), []int{2}},
		{"setvar from another variable", `
			SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=3"
			SecAction "id:2,phase:1,pass,nolog,setvar:tx.b=4"
			SecAction "id:3,phase:1,pass,nolog,setvar:tx.a=+%{tx.b}"
			SecRule TX:a "@eq 7" "id:4,` + phase2 + `"`, get("/"), []int{4}},
		{"setvar removes", `
			SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=3"
			SecAction "id:2,phase:1,pass,nolog,setvar:!tx.a"
			SecRule &TX:a "@eq 0" "id:4,` + phase2 + `"`, get("/"), []int{4}},
		{"skipAfter", `
			SecRule ARGS "@rx x" "id:1,` + phase2 + `,skipAfter:END"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"
			SecMarker END
			SecRule ARGS "@rx x" "id:3,` + phase2 + `"`, get("/?a=x"), []int{1, 3}},
		{"skipAfter passes rules of other phases", `
			SecRule ARGS "@rx x" "id:1,phase:1,pass,log,skipAfter:END"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"
			SecMarker END`, get("/?a=x"), []int{1, 2}},
		{"captures", `
			SecRule ARGS "@rx (a+)b" "id:1,phase:2,pass,nolog,capture,setvar:tx.got=%{tx.1}"
			SecRule TX:got "@streq aaa" "id:2,` + phase2 + `"`, get("/?q=aaab"), []int{2}},
		{"matched_var in a chain", `
			SecRule ARGS "@rx x" "id:1,` + phase2 + `,chain"
			SecRule MATCHED_VAR "@rx z" ""`, get("/?a=xz"), []int{1}},
		{"matched_vars holds all matches", `
			SecRule ARGS "@rx x" "id:1,` + phase2 + `,chain"
			SecRule MATCHED_VARS "@rx z" ""`, get("/?a=xz&b=x"), []int{1}},
		{"transformations", `SecRule ARGS "@streq evil" "id:1,` + phase2 + `,t:none,t:lowercase"`, get("/?a=EViL"), []int{1}},
		{"multiMatch sees the value before", `SecRule ARGS "@streq EViL" "id:1,` + phase2 + `,t:none,t:lowercase,multiMatch"`, get("/?a=EViL"), []int{1}},
		{"without multiMatch only the last", `SecRule ARGS "@streq EViL" "id:1,` + phase2 + `,t:none,t:lowercase"`, get("/?a=EViL"), nil},
		{"ctl removes a rule", `
			SecRule ARGS:off "@rx 1" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"`, get("/?a=x&off=1"), nil},
		{"ctl removes a target", `
			SecRule ARGS:off "@rx 1" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:a"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"
			SecRule ARGS "@rx x" "id:3,` + phase2 + `"`, get("/?a=x&off=1"), []int{3}},
		{"ctl removes a tag", `
			SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=attack-x"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `,tag:'attack-x'"
			SecRule ARGS "@rx x" "id:3,` + phase2 + `"`, get("/?a=x"), []int{3}},
		{"SecRuleRemoveById", `
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"
			SecRuleRemoveById 2`, get("/?a=x"), nil},
		{"SecRuleUpdateTargetById", `
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"
			SecRuleUpdateTargetById 2 "!ARGS:a"`, get("/?a=x"), nil},
		{"regex selector ignores case", `SecRule TX:/^Ab_/ "@rx x" "id:1,` + phase2 + `"
			SecAction "id:2,phase:1,pass,nolog,setvar:tx.aB_1=x"`, get("/"), []int{1}},
		{"PHP's name of an argument", `
			SecRule ARGS:a_b "@rx x" "id:1,` + phase2 + `"
			SecRule ARGS_NAMES "@streq a_b" "id:2,` + phase2 + `"
			SecRule &ARGS_NAMES "@eq 1" "id:3,` + phase2 + `"
			SecRule &ARGS:a_b "@eq 0" "id:4,` + phase2 + `"`, get("/?a.b=x"), []int{1, 2, 3, 4}},
		{"form body", `SecRule ARGS_POST:a "@rx x" "id:1,` + phase2 + `"`, post("application/x-www-form-urlencoded", "a=x"), []int{1}},
		{"JSON body", `
			SecRule REQUEST_HEADERS:Content-Type "@rx json" "id:9,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
			SecRule ARGS "@rx x" "id:1,` + phase2 + `"`, post("application/json", `{"a":["x"]}`), []int{1}},
		{"repeated header is also seen joined", `SecRule REQUEST_HEADERS:X-A "@streq 1, 2" "id:1,` + phase2 + `"`,
			get("/", "X-A", "1", "X-A", "2"), []int{1}},
		{"repeated header counts what was sent", `SecRule &REQUEST_HEADERS:X-A "@eq 2" "id:1,` + phase2 + `"`,
			get("/", "X-A", "1", "X-A", "2"), []int{1}},
		{"deny stops", `
			SecRule ARGS "@rx x" "id:1,phase:2,deny,log"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"`, get("/?a=x"), []int{1}},
		{"allow stops", `
			SecRule ARGS "@rx x" "id:1,phase:1,allow,log"
			SecRule ARGS "@rx x" "id:2,` + phase2 + `"`, get("/?a=x"), []int{1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEngine(t, Config{Rules: c.rules})
			// Twice: the second time with a transaction from the pool.
			for i := range 2 {
				tx, d := e.Begin(c.req)
				tx.Close()
				if want := append([]int{}, c.want...); !reflect.DeepEqual(ids(d.Matches), want) {
					t.Errorf("run %d reported %v, want %v", i, ids(d.Matches), want)
				}
			}
		})
	}
}

func TestModes(t *testing.T) {
	const rules = `SecRule ARGS "@rx x" "id:1,phase:2,deny,status:418,log,msg:'saw %{matched_var}'"`
	for mode, want := range map[Mode]Decision{
		Block:  {Action: ActionBlock, Status: 418, RuleID: 1, Reason: "saw x"},
		Detect: {Action: ActionAllow, RuleID: 1, Reason: "saw x"},
		Off:    {Action: ActionAllow},
	} {
		tx, d := newEngine(t, Config{Rules: rules, Mode: mode}).Begin(get("/?a=x"))
		tx.Close()
		if d.Action != want.Action || d.Status != want.Status || d.RuleID != want.RuleID || d.Reason != want.Reason {
			t.Errorf("%s: %+v", mode, d)
		}
		if (len(d.Matches) == 1) != (mode != Off) {
			t.Errorf("%s: matches %+v", mode, d.Matches)
		}
	}
	if _, err := New(Config{Mode: "loud"}); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

func TestUnknownNamesAreErrors(t *testing.T) {
	for _, rules := range []string{
		`SecRule NO_SUCH_VARIABLE "@rx x" "id:1,phase:2,pass"`,
		`SecRule ARGS "@noSuchOperator x" "id:1,phase:2,pass"`,
		`SecRule ARGS "@rx x" "id:1,phase:2,pass,t:noSuchTransformation"`,
		`SecRule ARGS "@rx (" "id:1,phase:2,pass"`,
		`SecRule ARGS "@rx x" "id:1,phase:2,pass,skipAfter:NOWHERE"`,
		"SecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"\nSecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"",
	} {
		if _, err := New(Config{Rules: rules, Files: CRSFiles}); err == nil {
			t.Errorf("accepted: %s", rules)
		}
	}
}

func TestExplanation(t *testing.T) {
	e := newEngine(t, Config{Rules: `
		SecAction "id:1,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5"
		SecRule ARGS "@rx evil" "id:7,phase:2,pass,log,t:none,t:lowercase,msg:'bad word',severity:'CRITICAL',tag:'attack-x',tag:'paranoia-level/1',setvar:tx.inbound_anomaly_score_pl1=+5"`})
	tx, d := e.Begin(get("/?q=an+EVIL+word"))
	defer tx.Close()
	if len(d.Matches) != 1 {
		t.Fatalf("%+v", d)
	}
	m := d.Matches[0]
	if m.RuleID != 7 || m.Message != "bad word" || m.Field != "ARGS:q" || m.Origin != "query" ||
		m.Value != "an evil word" || m.ScoreAdded != 5 || m.ParanoiaLevel != 1 || !strings.EqualFold(m.Severity, "critical") ||
		!reflect.DeepEqual(m.Transforms, []string{"lowercase"}) {
		t.Errorf("%+v", m)
	}
}

func TestWorkLimit(t *testing.T) {
	const rules = `
		SecRule ARGS "@rx ^a+$" "id:1,phase:2,pass,nolog,t:none,t:lowercase"
		SecRule ARGS "@rx end" "id:2,phase:2,deny,log"`
	req := get("/?q=" + strings.Repeat("a", 20000))
	run := func(cfg Config) Decision {
		cfg.Rules = rules
		tx, d := newEngine(t, cfg).Begin(req)
		tx.Close()
		return d
	}
	free := run(Config{})
	if free.Work.Exceeded || free.Work.Used < 20000 {
		t.Fatalf("without a limit: %+v", free.Work)
	}
	d := run(Config{WorkLimit: 10000})
	if !d.Work.Exceeded || d.Action != ActionBlock || d.Reason == "" {
		t.Errorf("over the limit: %+v", d)
	}
	if d := run(Config{WorkLimit: 10000, AllowOverLimit: true}); !d.Work.Exceeded || d.Action != ActionAllow {
		t.Errorf("over the limit, allowed: %+v", d)
	}
	if d := run(Config{WorkLimit: 10000, Mode: Detect}); d.Action != ActionAllow {
		t.Errorf("over the limit, detect: %+v", d)
	}
	if d := run(Config{WorkLimit: free.Work.Used + 1}); d.Work.Exceeded || d.Work.Used != free.Work.Used {
		t.Errorf("just under the limit: %+v", d.Work)
	}
}

func TestFindingsCount(t *testing.T) {
	e := newEngine(t, Config{
		Rules: `SecRule TX:inbound_anomaly_score_pl1 "@ge 5" "id:1,phase:2,deny,log"`,
		Inspect: []func(*Request, *fields.Parsed) []Finding{func(*Request, *fields.Parsed) []Finding {
			return []Finding{{RuleID: 100, Message: "extra", Score: 5}}
		}},
	})
	tx, d := e.Begin(get("/"))
	tx.Close()
	if d.Action != ActionBlock || !reflect.DeepEqual(ids(d.Matches), []int{100, 1}) {
		t.Errorf("%+v", d)
	}
}

func TestTruncatedBody(t *testing.T) {
	e := newEngine(t, Config{Rules: `
		SecRule REQUEST_HEADERS:Content-Type "@rx json" "id:9,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
		SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,pass,log"
		SecRule ARGS "@rx evil" "id:2,phase:2,pass,log"`})
	req := post("application/json", `{"a":"evil","b":"cut o`)
	tx, d := e.Begin(req)
	tx.Close()
	if !reflect.DeepEqual(ids(d.Matches), []int{1, 2}) {
		t.Errorf("a malformed body: %v", ids(d.Matches))
	}
	req.BodyTruncated = true
	tx, d = e.Begin(req)
	tx.Close()
	if !reflect.DeepEqual(ids(d.Matches), []int{2}) {
		t.Errorf("a truncated body: %v", ids(d.Matches))
	}
}

func TestResponse(t *testing.T) {
	e := newEngine(t, Config{Rules: `
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/html
		SecRule RESPONSE_STATUS "@streq 500" "id:1,phase:3,pass,log"
		SecRule RESPONSE_BODY "@rx secret" "id:2,phase:4,deny,status:502,log"`})
	tx, _ := e.Begin(get("/"))
	defer tx.Close()
	d := tx.InspectResponse(&Response{Status: 500, Proto: "HTTP/1.1",
		Headers: []Header{{Name: "Content-Type", Value: "text/html"}}, Body: []byte("a secret")})
	if d.Action != ActionBlock || d.Status != 502 || !reflect.DeepEqual(ids(d.Matches), []int{1, 2}) {
		t.Errorf("%+v", d)
	}
}

func TestReportedNamesKeepTheirCase(t *testing.T) {
	e := newEngine(t, Config{Rules: `SecRule REQUEST_HEADERS:referer "@rx x" "id:1,phase:2,pass,log,logdata:'%{MATCHED_VAR_NAME}'"`})
	tx, d := e.Begin(get("/", "Referer", "x"))
	defer tx.Close()
	if len(d.Matches) != 1 || d.Matches[0].Field != "REQUEST_HEADERS:Referer" || d.Matches[0].Data != "REQUEST_HEADERS:Referer" {
		t.Errorf("%+v", d.Matches)
	}
}

// crsEngine compiles the whole Core Rule Set once for all the tests that need it.
var crsEngine = sync.OnceValues(func() (*Engine, error) {
	rules, err := CRS(CRSOptions{})
	if err != nil {
		return nil, err
	}
	return New(Config{Rules: rules, Files: CRSFiles})
})

func TestCRS(t *testing.T) {
	e, err := crsEngine()
	if err != nil {
		t.Fatal(err)
	}
	browser := []string{"User-Agent", "Mozilla/5.0", "Accept", "*/*"}
	for _, c := range []struct {
		uri   string
		block bool
	}{
		{"/", false},
		{"/search?q=how+to+select+a+good+book&page=2", false},
		{"/?id=1'+OR+'1'='1", true},
		{"/?q=<script>alert(1)</script>", true},
		{"/?f=../../../../etc/passwd", true},
		{"/?q=${jndi:ldap://x.test/a}", true},
	} {
		tx, d := e.Begin(get(c.uri, browser...))
		tx.Close()
		if (d.Action == ActionBlock) != c.block {
			t.Errorf("%s: %+v", c.uri, d)
		}
		if c.block && (d.Score < d.Threshold || d.Threshold == 0 || len(d.Matches) == 0) {
			t.Errorf("%s: a block without its explanation: %+v", c.uri, d)
		}
	}
}

// One engine serves many requests at once; none may see the state of another.
func TestConcurrentRequests(t *testing.T) {
	e, err := crsEngine()
	if err != nil {
		t.Fatal(err)
	}
	uris := []string{"/?a=1", "/?id=1'+OR+'1'='1", "/?q=<script>alert(1)</script>", "/?f=../../../../etc/passwd"}
	run := func(uri string) string {
		tx, d := e.Begin(get(uri, "User-Agent", "x", "Accept", "*/*"))
		defer tx.Close()
		return fmt.Sprint(d)
	}
	want := map[string]string{}
	for _, u := range uris {
		want[u] = run(u)
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(g)))
			for range 40 {
				u := uris[r.Intn(len(uris))]
				if got := run(u); got != want[u] {
					t.Errorf("%s:\n got %s\nwant %s", u, got, want[u])
					return
				}
			}
		}()
	}
	wg.Wait()
}

// The prefilter may only skip work, never change a verdict: with it disabled every request
// must be judged the same.
func TestPrefilterChangesNothing(t *testing.T) {
	e, err := crsEngine()
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := CRS(CRSOptions{})
	plain := newEngine(t, Config{Rules: rules, Files: CRSFiles})
	for _, r := range plain.rules {
		for ; r != nil; r = r.next {
			r.check = -1
		}
	}
	pieces := []string{"select", "union", "' or 1=1", "<script", "onload=", "javascript:", "../", "/etc/passwd", ";", "|cat ",
		"$(", "`id`", "%00", "%252e", "\\u003c", "<?php", "system(", "http://", "a", "=", "&", " ", "\"", "'", "--", "/*", "*/", "é", "\xff",
		"${jndi:", "eval(", "{{7*7}}", "O:4:\"", "sleep(5)", "0x3c", "\r\n", "Set-Cookie:", "wget ", "K", "ſ"}
	r := rand.New(rand.NewSource(1))
	for i := range 250 {
		var b strings.Builder
		for range 1 + r.Intn(6) {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		req := post("text/plain", b.String())
		if i%2 == 0 {
			req = post("application/x-www-form-urlencoded", "q="+b.String())
		}
		req.Headers = append(req.Headers, Header{Name: "Cookie", Value: "c=" + b.String()})
		tx1, d1 := e.Begin(req)
		tx2, d2 := plain.Begin(req)
		tx1.Close()
		tx2.Close()
		d1.Work, d2.Work = Work{}, Work{}
		if !reflect.DeepEqual(d1, d2) {
			t.Fatalf("%q\nwith prefilter    %+v\nwithout prefilter %+v", b.String(), d1, d2)
		}
	}
}
