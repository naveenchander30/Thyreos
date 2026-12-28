package learn

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/naveenchander30/thyreos/internal/fields"
)

var testKey = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// clock is a settable time source. Tests that change it do so from one goroutine.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTest(opt Options) (*Learner, *clock) {
	c := &clock{time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)}
	opt.Now = c.now
	if opt.HashKey == nil {
		opt.HashKey = &testKey
	}
	return New(opt), c
}

func ip(n int) string { return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255) }

func query(client string, kv ...string) *fields.Parsed {
	p := &fields.Parsed{RemoteAddr: client}
	for i := 0; i < len(kv); i += 2 {
		p.ArgsGet = append(p.ArgsGet, fields.Field{Name: kv[i], Value: kv[i+1], Origin: fields.FromQuery})
	}
	return p
}

func post(client string, origin fields.Origin, kv ...string) *fields.Parsed {
	p := query(client, kv...)
	p.ArgsPost, p.ArgsGet = p.ArgsGet, nil
	for i := range p.ArgsPost {
		p.ArgsPost[i].Origin = origin
	}
	return p
}

// small asks for little evidence, so that tests stay short.
var small = Options{MinSamples: 200, MinClients: 10, MinAge: 24 * time.Hour}

// feed sends n requests from 40 clients, spread over two days.
func feed(l *Learner, c *clock, n int, f func(i int, client string)) {
	for i := range n {
		f(i, ip(i%40))
		c.advance(48 * time.Hour / time.Duration(n))
	}
}

func find(t *testing.T, list []Suggestion, method, path, param string, kind Kind) Suggestion {
	t.Helper()
	for _, s := range list {
		if s.Method == method && s.Path == path && s.Param == param && s.Kind == kind {
			return s
		}
	}
	var have []string
	for _, s := range list {
		have = append(have, s.Summary)
	}
	t.Fatalf("no %s suggestion for %s %s %s; have:\n%s", kind, method, path, param, strings.Join(have, "\n"))
	return Suggestion{}
}

// parsedRule is a learned rule taken apart by a reader that knows only the subset of SecLang
// the generator may use. Anything else is an error.
type parsedRule struct {
	id     int
	method string
	path   []func(string) bool
	name   func(string) bool
	value  func(string) bool
}

var (
	headLine  = regexp.MustCompile(`\ASecRule REQUEST_METHOD "@streq ([A-Z]+)" "id:([0-9]+),phase:2,pass,t:none,log,msg:'([^'"\\%]*)',tag:'thyreos/learned',severity:'CRITICAL',chain"\z`)
	pathLine  = regexp.MustCompile(`\ASecRule REQUEST_FILENAME "(!?)@rx (\\A[^" ]*\\z)" "t:none,chain"\z`)
	valueLine = regexp.MustCompile(`\ASecRule (ARGS(?:_GET|_POST)?):([^" ]+) "(!?)@(rx|gt) ([^"]+)" "(t:none|t:none,t:length),setvar:'tx.inbound_anomaly_score_pl1=\+%\{tx.critical_anomaly_score\}'"\z`)
	contLine  = regexp.MustCompile(`\\\n *`)
)

func parseRule(text string) (r parsedRule, err error) {
	// Engines that compile in multi-line mode are the hard case for anchors.
	compile := func(p string) (*regexp.Regexp, error) { return regexp.Compile("(?sm)" + p) }
	lines := strings.Split(strings.TrimSuffix(contLine.ReplaceAllString(text, ""), "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimLeft(lines[i], " ")
	}
	if len(lines) < 3 || len(lines) > 4 {
		return r, fmt.Errorf("%d rules in chain", len(lines))
	}
	h := headLine.FindStringSubmatch(lines[0])
	if h == nil {
		return r, fmt.Errorf("bad head %q", lines[0])
	}
	r.method = h[1]
	r.id, _ = strconv.Atoi(h[2])
	for _, line := range lines[1 : len(lines)-1] {
		m := pathLine.FindStringSubmatch(line)
		if m == nil {
			return r, fmt.Errorf("bad path rule %q", line)
		}
		re, err := compile(m[2])
		if err != nil {
			return r, err
		}
		not := m[1] == "!"
		r.path = append(r.path, func(s string) bool { return re.MatchString(s) != not })
	}
	v := valueLine.FindStringSubmatch(lines[len(lines)-1])
	if v == nil {
		return r, fmt.Errorf("bad value rule %q", lines[len(lines)-1])
	}
	if sel := v[2]; sel[0] == '/' {
		if strings.ContainsAny(sel, `\|, `) || strings.Count(sel, "/") != 2 {
			return r, fmt.Errorf("bad selector %q", sel)
		}
		re, err := compile("(?i)" + strings.Trim(sel, "/"))
		if err != nil {
			return r, err
		}
		r.name = re.MatchString
	} else {
		if !regexp.MustCompile(`\A[A-Za-z0-9_.-]+\z`).MatchString(sel) {
			return r, fmt.Errorf("bad selector %q", sel)
		}
		r.name = func(s string) bool { return strings.EqualFold(s, sel) }
	}
	if v[4] == "gt" {
		n, err := strconv.Atoi(v[5])
		r.value = func(s string) bool { return len(s) > n }
		return r, err
	}
	re, err := compile(v[5])
	if err != nil {
		return r, err
	}
	not := v[3] == "!"
	r.value = func(s string) bool { return re.MatchString(s) != not }
	return r, nil
}

func (r parsedRule) fires(method, path, name, value string) bool {
	if method != r.method || !r.name(name) || !r.value(value) {
		return false
	}
	for _, f := range r.path {
		if !f(path) {
			return false
		}
	}
	return true
}

func mustParse(t *testing.T, s Suggestion) parsedRule {
	t.Helper()
	r, err := parseRule(s.Rule)
	if err != nil {
		t.Fatalf("%v in\n%s", err, s.Rule)
	}
	if r.id != s.ID {
		t.Fatalf("rule has id %d, suggestion %d", r.id, s.ID)
	}
	return r
}
