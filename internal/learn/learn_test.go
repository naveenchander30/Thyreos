package learn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/naveenchander30/thyreos/internal/fields"
)

const attacker = "203.0.113.66"

var words = strings.Fields("red green blue shirt shoe hat large small cotton wool it's cheap, new (sale)")

// simulate sends ordinary shop traffic of ten days, and with evil an attacker who, from one
// address, floods random paths, random names and hostile values that the rules let through.
func simulate(l *Learner, c *clock, evil bool) {
	r := rand.New(rand.NewPCG(1, 2))
	pick := func(list ...string) string { return list[r.IntN(len(list))] }
	const n = 20000
	for i := range n {
		client := ip(r.IntN(300))
		switch i % 5 {
		case 0:
			l.Observe("GET", fmt.Sprintf("/users/%d", r.IntN(1e6)), query(client, "tab", pick("posts", "likes", "about")), true)
		case 1:
			kv := []string{"q", pick(words...) + " " + pick(words...), "page", fmt.Sprint(1 + r.IntN(30))}
			if r.IntN(3) == 0 {
				kv = append(kv, "sort", pick("asc", "desc"))
			}
			l.Observe("GET", "/search", query(client, kv...), true)
		case 2:
			l.Observe("POST", "/orders", post(client, fields.FromJSON,
				"json.items.0.sku", fmt.Sprintf("SKU-%05d", r.IntN(1e5)), "json.items.0.count", fmt.Sprint(1+r.IntN(9)),
				"json.items.1.sku", fmt.Sprintf("SKU-%05d", r.IntN(1e5)), "json.items.1.count", fmt.Sprint(1+r.IntN(9)),
				"json.gift", pick("true", "false"), "json.note", pick("", "", pick(words...)+" please")), true)
		case 3:
			slug := fmt.Sprintf("%s-%s-%d", pick("red", "blue", "green"), pick("shoe", "hat"), r.IntN(400))
			l.Observe("GET", "/products/"+slug, query(client, "ref", fmt.Sprintf("c%d", r.IntN(1e6))), true)
		case 4:
			l.Observe("POST", "/login", post(client, fields.FromForm,
				"email", fmt.Sprintf("user%d@example.org", r.IntN(1e4)), "password", fmt.Sprintf("p%x!", r.Uint64())), true)
		}
		if evil {
			junk := fmt.Sprintf("x%x", r.Uint64())
			l.Observe("GET", "/"+junk, query(attacker), true)
			l.Observe("GET", "/"+junk+"/"+junk, query(attacker, junk, junk), true)
			l.Observe("GET", "/search", query(attacker, junk, "1", "page", "1;"+junk, "sort", junk,
				"q", "<"+strings.Repeat("a", 3000)+">"), true)
			l.Observe("GET", "/users/1", query(attacker, "tab", "../../etc/passwd"), true)
			l.Observe("POST", "/login", post(attacker, fields.FromForm, "email", "' or 1=1", "password", "x"), true)
		}
		c.advance(10 * 24 * time.Hour / n)
	}
}

// attacked is a simulation with an attacker, for tests that only read it.
var attacked = sync.OnceValue(func() *Learner {
	l, c := newTest(Options{})
	simulate(l, c, true)
	l.Suggest() // assigns the ids
	return l
})

func TestSimulation(t *testing.T) {
	for _, evil := range []bool{false, true} {
		t.Run(fmt.Sprintf("attacker=%v", evil), func(t *testing.T) {
			t.Parallel()
			var l *Learner
			if evil {
				l = attacked()
			} else {
				var c *clock
				l, c = newTest(Options{})
				simulate(l, c, false)
			}
			st := l.Stats()
			if st.Endpoints < 5 || st.Endpoints > 40 || st.Dropped != 0 {
				t.Errorf("stats %+v", st)
			}
			if st.Seen != st.Learned+st.Refused+st.Blocked+st.OverQuota+st.Dropped {
				t.Errorf("counters do not add up: %+v", st)
			}
			got := l.Suggest()
			for _, w := range []struct {
				method, path, param string
				kind                Kind
				typ                 Type
				url, name           string
				good, bad           []string
			}{
				{"GET", "/users/{id}", "tab", KindPattern, Enum, "/users/17", "tab",
					[]string{"posts", "likes"}, []string{"../../etc/passwd", "posts'", "posts\n<x>", ""}},
				{"GET", "/search", "page", KindPattern, Integer, "/search", "page",
					[]string{"1", "30", "1234"}, []string{"1;x", "1 or 1=1", "1\n<script>", "123456789"}},
				{"GET", "/search", "sort", KindPattern, Enum, "/search", "sort",
					[]string{"asc", "desc"}, []string{"asc,(select 1)", "ascx"}},
				{"GET", "/search", "q", KindChars, Text, "/search", "q",
					[]string{"it's (sale)", "caf\xe9"}, []string{"<script>", "a`id`", "\x00"}},
				{"GET", "/search", "q", KindLength, Text, "/search", "q",
					[]string{"it's (sale)"}, []string{strings.Repeat("a", 65)}},
				{"POST", "/orders", "json.items.[].sku", KindPattern, Token, "/orders", "json.items.7.sku",
					[]string{"SKU-1"}, []string{"SKU'1"}},
				{"POST", "/orders", "json.items.[].count", KindPattern, Integer, "/orders/", "json.items.12.count",
					[]string{"3"}, []string{"3)"}},
				{"POST", "/orders", "json.gift", KindPattern, Boolean, "/orders", "json.gift",
					[]string{"true"}, []string{"1"}},
				{"POST", "/orders", "json.note", KindChars, Text, "/orders", "json.note", []string{"", "a b"}, []string{"{{7*7}}"}},
				{"POST", "/login", "email", KindPattern, Email, "/login", "EMAIL",
					[]string{"a@b.org"}, []string{"' or 1=1"}},
				{"GET", "/products/{id}", "ref", KindPattern, Token, "/products/red-shoe-9999", "ref",
					[]string{"c12"}, []string{"c 12"}},
			} {
				s := find(t, got, w.method, w.path, w.param, w.kind)
				if s.Type != w.typ {
					t.Errorf("%s: type %s, want %s", s.Summary, s.Type, w.typ)
				}
				r := mustParse(t, s)
				for _, v := range w.good {
					if r.fires(w.method, w.url, w.name, v) {
						t.Errorf("%s: fires on %q", s.Summary, v)
					}
				}
				for _, v := range w.bad {
					if !r.fires(w.method, w.url, w.name, v) {
						t.Errorf("%s: silent on %.30q", s.Summary, v)
					}
				}
				if r.fires(w.method, w.url+"/more", w.name, w.bad[0]) || r.fires("PUT", w.url, w.name, w.bad[0]) {
					t.Errorf("%s: fires elsewhere", s.Summary)
				}
				if !evil && s.Effect.Flagged != 0 {
					t.Errorf("%s: %s", s.Summary, s.Effect.Text)
				}
			}
			for _, s := range got {
				mustParse(t, s)
				if s.Param == "password" && s.Kind == KindChars {
					t.Errorf("restricts the characters of passwords: %s", s.Summary)
				}
				if strings.Contains(s.Param, "x") || s.Path == "/{id}" {
					t.Errorf("learned from the attacker: %s", s.Summary)
				}
			}
			if evil {
				s := find(t, got, "GET", "/search", "page", KindPattern)
				if len(s.Outliers) == 0 || s.Outliers[0].Clients != 1 || s.Effect.Flagged == 0 {
					t.Errorf("attack not reported: %+v %+v", s.Outliers, s.Effect)
				}
			}
			// Nothing that looks like a value or an address may be saved.
			var file bytes.Buffer
			if err := l.Save(&file); err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"SKU-", "example.org", "passwd", attacker, ip(5), "cotton"} {
				if strings.Contains(file.String(), secret) {
					t.Errorf("the profile contains %q", secret)
				}
			}
		})
	}
}

// Sending legal requests does not help one client to become part of the profile, and what a
// few clients agree on does, as the package documentation admits.
func TestPoisoning(t *testing.T) {
	t.Parallel()
	for _, clients := range []int{1, 3, 8} {
		l, c := newTest(small)
		feed(l, c, 2000, func(i int, client string) {
			l.Observe("GET", "/item", query(client, "id", fmt.Sprint(i)), true)
			l.Observe("GET", "/item", query(fmt.Sprintf("198.51.100.%d", i%clients), "id", "1 union"), true)
		})
		s := l.Suggest()
		integer := len(s) > 0 && s[0].Type == Integer
		if integer != (clients < 4) {
			t.Errorf("%d attackers: %+v", clients, s)
		}
	}
	// The addresses of one IPv6 /64 are one client.
	l, _ := newTest(small)
	if l.client("2001:db8::1") != l.client("2001:db8::ffff:2") || l.client("2001:db8::1") == l.client("2001:db8:0:1::1") {
		t.Error("IPv6 clients are not told apart by /64")
	}
	if l.client("::ffff:10.0.0.1") != l.client("10.0.0.1") {
		t.Error("mapped IPv4 address is another client")
	}
}

func TestReadiness(t *testing.T) {
	run := func(n, clients int, span time.Duration) int {
		l, c := newTest(small)
		for i := range n {
			l.Observe("GET", "/a", query(ip(i%clients), "id", "1"), true)
			c.advance(span / time.Duration(n))
		}
		return len(l.Suggest())
	}
	if got := run(600, 40, 48*time.Hour); got != 1 {
		t.Errorf("enough evidence: %d suggestions", got)
	}
	if got := run(150, 40, 48*time.Hour); got != 0 {
		t.Errorf("too few samples: %d", got)
	}
	if got := run(600, 5, 48*time.Hour); got != 0 {
		t.Errorf("too few clients: %d", got)
	}
	if got := run(600, 40, 12*time.Hour); got != 0 {
		t.Errorf("too young: %d", got)
	}
	l, c := newTest(small)
	feed(l, c, 600, func(_ int, client string) { l.Observe("GET", "/a", query(client, "id", "1"), false) })
	if st := l.Stats(); st.Blocked != 600 || st.Endpoints != 0 {
		t.Errorf("learned from blocked requests: %+v", st)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	t.Parallel()
	opt := small
	opt.MaxEndpoints, opt.MaxParams, opt.MaxParamsPerEndpoint = 50, 100, 10
	l, c := newTest(opt)
	for i := range 30 {
		l.Observe("GET", "/real", query(ip(i), "id", "1"), true)
	}
	r := rand.New(rand.NewPCG(3, 4))
	// A botnet that agrees on names: everything it invents is admitted while there is room.
	for i := range 40000 {
		c.advance(time.Second)
		word := fmt.Sprintf("w%d", i/3)
		bot := ip(1000 + i%3 + 3*r.IntN(2000))
		l.Observe("GET", "/"+word, query(bot, word, "1"), true)
		l.Observe("GET", "/real", query(bot, word, "1"), true)
		l.Observe("GET", "/a/"+word+"/b/"+word, query(bot), true)
	}
	st := l.Stats()
	if st.Endpoints > 50 || st.Params > 100 || l.nodes > l.maxNodes() {
		t.Errorf("over the limits: %+v, %d nodes", st, l.nodes)
	}
	if n, p := l.nodes, st.Params; true {
		l.recount()
		if n != l.nodes || p != int(l.params.Load()) || st.Endpoints != l.endpoints {
			t.Errorf("totals drifted: %d nodes %+v, recount %d %d %d", n, st, l.nodes, l.params.Load(), l.endpoints)
		}
	}
	if ep, _, _ := l.root.resolve(0, []segment{{"real"}}); ep == nil || len(ep.params) > 10 || ep.params[paramKey{"id", fields.FromQuery, false}] == nil {
		t.Error("the real endpoint or its parameter was lost")
	}
}

func TestExpiry(t *testing.T) {
	opt := small
	opt.MaxEndpoints = 2
	l, c := newTest(opt)
	visit := func(path string, clients int) {
		for i := range clients {
			l.Observe("GET", path, query(ip(i)), true)
		}
	}
	has := func(path string) bool {
		ep, _, _ := l.root.resolve(0, []segment{{path}})
		return ep != nil
	}
	visit("/real", 30)
	visit("/junk", 3)
	visit("/new", 3)
	if has("new") {
		t.Fatal("admitted over the limit")
	}
	c.advance(25 * time.Hour)
	visit("/new", 3)
	if !has("new") || has("junk") || !has("real") {
		t.Errorf("after a day: new %v junk %v real %v", has("new"), has("junk"), has("real"))
	}
}

func TestVariablePositions(t *testing.T) {
	t.Parallel()
	l, c := newTest(small)
	r := rand.New(rand.NewPCG(5, 6))
	feed(l, c, 12000, func(i int, client string) {
		client = ip(r.IntN(200))
		l.Observe("GET", "/about", query(client), true)
		l.Observe("GET", "/u/me/settings", query(client, "v", "1"), true)
		name := fmt.Sprintf("n%c%c%c", 'a'+r.IntN(26), 'a'+r.IntN(26), 'a'+r.IntN(26))
		l.Observe("GET", "/u/"+name+"/settings", query(client, "v", "1"), true)
	})
	var paths []string
	for _, p := range func() []profile { ps, _ := l.snapshot(l.ready); return ps }() {
		paths = append(paths, template(p.segs))
	}
	if got := strings.Join(paths, " "); got != "/about /u/me/settings /u/{id}/settings" {
		t.Errorf("templates: %s", got)
	}
	r1 := mustParse(t, find(t, l.Suggest(), "GET", "/u/{id}/settings", "v", KindPattern))
	if r1.fires("GET", "/u/me/settings", "v", "x") || !r1.fires("GET", "/u/nobody/settings", "v", "x") {
		t.Error("the general rule must leave the specific endpoint alone")
	}

	// One client cannot make a position variable, however many paths it invents.
	l, _ = newTest(small)
	for i := range 100000 {
		l.Observe("GET", fmt.Sprintf("/x%d", i), query(attacker), true)
	}
	if l.root.wild || l.root.variety.count() > 40 {
		t.Errorf("one client made the root variable: %d bits", l.root.variety.count())
	}
}

func TestSamePlaceNames(t *testing.T) {
	l, c := newTest(small)
	feed(l, c, 1000, func(i int, client string) {
		p := query(client, "id", fmt.Sprint(i))
		p.ArgsPost = []fields.Field{{Name: "ID", Value: "a b", Origin: fields.FromForm}}
		l.Observe("POST", "/x", p, true)
	})
	got := l.Suggest()
	if s := find(t, got, "POST", "/x", "id", KindPattern); !strings.Contains(s.Rule, "ARGS_GET:id") {
		t.Errorf("query and form share a rule:\n%s", s.Rule)
	}
	if s := find(t, got, "POST", "/x", "id", KindChars); !strings.Contains(s.Rule, "ARGS_POST:id") {
		t.Errorf("query and form share a rule:\n%s", s.Rule)
	}
}

func TestLongValuesGetALengthRule(t *testing.T) {
	l, c := newTest(small)
	feed(l, c, 1000, func(i int, client string) {
		l.Observe("GET", "/x", query(client, "t", strings.Repeat("a", 500+i%500)), true)
	})
	got := l.Suggest()
	if s := find(t, got, "GET", "/x", "t", KindPattern); !strings.Contains(s.Rule, "+\\z") {
		t.Errorf("pattern has a limit:\n%s", s.Rule)
	}
	r := mustParse(t, find(t, got, "GET", "/x", "t", KindLength))
	if r.fires("GET", "/x", "t", strings.Repeat("a", 2048)) || !r.fires("GET", "/x", "t", strings.Repeat("a", 2049)) {
		t.Error("wrong limit")
	}
}

func TestSaveLoad(t *testing.T) {
	t.Parallel()
	l := attacked()
	want := l.Suggest()
	var file bytes.Buffer
	if err := l.Save(&file); err != nil {
		t.Fatal(err)
	}
	saved := file.String()

	other := [16]byte{99}
	l2, c2 := newTest(Options{HashKey: &other})
	c2.t = l.opt.Now()
	if err := l2.Load(strings.NewReader(saved)); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(l2.Suggest())
	if !bytes.Equal(a, b) {
		t.Errorf("suggestions changed:\n%s\n%s", a, b)
	}
	var again bytes.Buffer
	if err := l2.Save(&again); err != nil || again.String() != saved {
		t.Errorf("saving a loaded profile changes it (%v)", err)
	}
	// Restarts must not multiply one attacker into several clients.
	before := find(t, want, "GET", "/search", "page", KindPattern).Outliers[0]
	for i := range 50 {
		l2.Observe("GET", "/search", query(attacker, "page", fmt.Sprintf("1;%d", i)), true)
	}
	after := find(t, l2.Suggest(), "GET", "/search", "page", KindPattern).Outliers[0]
	if after.Clients != 1 || after.Values != before.Values+50 {
		t.Errorf("outlier after restart: %+v, before %+v", after, before)
	}
	// A variable position is still variable.
	l2.Observe("GET", "/products/never-seen", query(ip(1)), true)
	if ep, _, _ := l2.root.resolve(0, []segment{{"products"}, {"also-new"}}); ep == nil {
		t.Error("the variable position was forgotten")
	}
}

func TestRuleIDs(t *testing.T) {
	traffic := func(l *Learner, c *clock, names ...string) {
		feed(l, c, 1000, func(i int, client string) {
			for _, n := range names {
				l.Observe("GET", "/x", query(client, n, "1"), true)
			}
		})
	}
	a, ca := newTest(small)
	traffic(a, ca, "a", "b")
	key := [16]byte{7}
	opt := small
	opt.HashKey = &key
	b, cb := newTest(opt)
	traffic(b, cb, "z", "b")
	ida := find(t, a.Suggest(), "GET", "/x", "b", KindPattern).ID
	if idb := find(t, b.Suggest(), "GET", "/x", "b", KindPattern).ID; ida != idb || ida < 9500000 || ida >= 9540000 {
		t.Errorf("ids %d and %d", ida, idb)
	}
	// A range that is too small gives unique ids to some and drops the rest.
	opt = small
	opt.IDBase, opt.IDCount = 100, 2
	d, cd := newTest(opt)
	traffic(d, cd, "a", "b", "c")
	first := d.Suggest()
	if len(first) != 2 || first[0].ID == first[1].ID || first[0].ID < 100 || first[1].ID > 101 {
		t.Errorf("small range: %+v", first)
	}
	if again := d.Suggest(); again[0].ID != first[0].ID || again[1].ID != first[1].ID {
		t.Error("ids moved")
	}
}

func TestLoadRejects(t *testing.T) {
	l, c := newTest(small)
	feed(l, c, 300, func(_ int, client string) { l.Observe("GET", "/x", query(client, "a", "1"), true) })
	var file bytes.Buffer
	if err := l.Save(&file); err != nil {
		t.Fatal(err)
	}
	good := file.String()
	ep := `{"method":"GET","path":["x"],"samples":1,"clients":1,"first":1,"last":1}`
	for name, text := range map[string]string{
		"empty":            "",
		"trailing data":    good + "{}",
		"version":          strings.Replace(good, `"version":1`, `"version":2`, 1),
		"unknown field":    strings.Replace(good, `"samples"`, `"sample"`, 1),
		"method":           strings.Replace(good, `"GET"`, `"GET\""`, 1),
		"segment":          strings.Replace(good, `["x"]`, `["x\""]`, 1),
		"empty segment":    strings.Replace(good, `["x"]`, `[""]`, 1),
		"deep path":        strings.Replace(good, `["x"]`, `["x"`+strings.Repeat(",null", 16)+`]`, 1),
		"name":             strings.Replace(good, `"name":"a"`, `"name":"a\n"`, 1),
		"origin":           strings.Replace(good, `"origin":"query"`, `"origin":"cookie"`, 1),
		"future":           strings.Replace(good, `"last":17`, `"last":97`, 1),
		"counts":           strings.Replace(good, `"lengths":[[`, `"lengths":[[1`, 1),
		"duplicate":        `{"version":1,"endpoints":[` + ep + `,` + ep + `]}`,
		"many endpoints":   `{"version":1,"endpoints":[` + strings.Repeat(ep+",", 1001) + ep + `]}`,
		"endpoints object": `{"version":1,"endpoints":{}}`,
		"wrong type":       `{"version":1,"endpoints":[[]]}`,
		"duplicate ids":    `{"version":1,"endpoints":[],"rule_ids":{"a":9500000,"b":9500000}}`,
	} {
		if text == good {
			t.Fatalf("%s: the test changes nothing", name)
		}
		if err := l.Load(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(l.Suggest()) != 1 {
		t.Error("a failed Load changed the profiles")
	}
	opt := small
	opt.MaxProfileBytes = 100
	tiny, _ := newTest(opt)
	if err := tiny.Load(strings.NewReader(good)); err == nil {
		t.Error("size limit ignored")
	}
}

func FuzzLoad(f *testing.F) {
	// The seed is kept small: the fuzzer spends its time on shrinking large inputs otherwise.
	l, c := newTest(small)
	feed(l, c, 300, func(i int, client string) {
		l.Observe("GET", "/x/1", query(client, "a", []string{"up", "down"}[i%2]), true)
	})
	l.Suggest()
	var file bytes.Buffer
	if err := l.Save(&file); err != nil {
		f.Fatal(err)
	}
	f.Add(file.Bytes())
	f.Add([]byte(`{"version":1,"endpoints":[{"method":"GET","path":["x",null],"samples":900,"clients":90,"first":1,"last":999999,
		"params":[{"name":"a[]","origin":"json","present":900,"first":1,"last":999999,"empty":[0,0],
		"shapes":[[900,90]],"lengths":[[900,90]],"classes":[],"enum":{"values":{"ab":[400,40]},"rest":[1,1]}}]}],"variable":[["x"],[]]}`))
	f.Add([]byte(`{"version":1,"endpoints":[{}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, _ := newTest(small)
		if l.Load(bytes.NewReader(data)) != nil {
			return
		}
		for _, s := range l.Suggest() {
			mustParse(t, s)
		}
		if _, err := l.OpenAPI("x"); err != nil {
			t.Fatal(err)
		}
		l.Observe("GET", "/x/y", query(ip(1), "a", "b"), true)
		var out bytes.Buffer
		if err := l.Save(&out); err != nil {
			t.Fatal(err)
		}
		l2, _ := newTest(small)
		if err := l2.Load(&out); err != nil {
			t.Fatalf("cannot load what was saved: %v", err)
		}
	})
}

func TestOpenAPI(t *testing.T) {
	t.Parallel()
	l := attacked()
	out, err := l.OpenAPI("Shop: \"draft\"\n")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		OpenAPI string
		Info    struct{ Title string }
		Paths   map[string]map[string]struct {
			Parameters []struct {
				Name, In string
				Required bool
				Schema   map[string]any
			}
			RequestBody struct {
				Content map[string]struct{ Schema map[string]any }
			} `yaml:"requestBody"`
		}
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" || doc.Info.Title != "Shop: \"draft\"\n" {
		t.Errorf("head: %+v", doc)
	}
	got := map[string]string{}
	for path, ops := range doc.Paths {
		for m, op := range ops {
			for _, p := range op.Parameters {
				got[m+" "+path+" "+p.Name] = fmt.Sprint(p.In, p.Required, p.Schema["type"], p.Schema["enum"])
			}
			for media, body := range op.RequestBody.Content {
				got[m+" "+path+" "+media] = fmt.Sprint(body.Schema)
			}
		}
	}
	for key, want := range map[string]string{
		"get /users/{id} id":  "path true string <nil>",
		"get /users/{id} tab": "query true string [about likes posts]",
		"get /search page":    "query true integer <nil>",
		"get /search sort":    "query false string [asc desc]",
	} {
		if strings.ReplaceAll(got[key], " ", "") != strings.ReplaceAll(want, " ", "") {
			t.Errorf("%s: %q, want %q", key, got[key], want)
		}
	}
	for key, want := range map[string][]string{
		"post /orders application/json":                 {"items:map[items:map[properties:map[count:map[pattern:^-?[0-9]+$ type:[integer string]]", "gift:map["},
		"post /login application/x-www-form-urlencoded": {"email:map[format:email type:string]", "required:[email password]"},
	} {
		for _, w := range want {
			if !strings.Contains(got[key], w) {
				t.Errorf("%s: %s\nlacks %s", key, got[key], w)
			}
		}
	}
	if t.Failed() {
		t.Logf("%s", out)
	}
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	l := New(small)
	var wg sync.WaitGroup
	const workers, each = 16, 3000
	for w := range workers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(w), 1))
			for i := range each {
				p := query(ip(r.IntN(200)), "id", fmt.Sprint(i), fmt.Sprintf("n%d", r.IntN(90)), "ab")
				path := "/hot"
				switch i % 4 {
				case 1:
					path = fmt.Sprintf("/v/s%d", r.IntN(500))
				case 2:
					path = fmt.Sprintf("/r%d", r.IntN(1e9))
				}
				l.Observe("GET", path, p, i%50 != 0)
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			l.Suggest()
			_, _ = l.OpenAPI("x")
			var b bytes.Buffer
			if err := l.Save(&b); err != nil {
				t.Error(err)
			}
			if err := l.Load(&b); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	st := l.Stats()
	if st.Seen != workers*each || st.Seen != st.Learned+st.Refused+st.Blocked+st.OverQuota+st.Dropped {
		t.Errorf("counters do not add up: %+v", st)
	}
	t.Logf("%+v", st)
}

func BenchmarkObserve(b *testing.B) {
	form := query("", "q", "red shoes", "page", "12", "sort", "asc", "session", "a8f3c2d1e0", "note", strings.Repeat("some words ", 20))
	for _, c := range []struct {
		name  string
		quota uint32
		path  func(i int) string
	}{
		{"learned", 1 << 31, func(int) string { return "/search" }},
		{"over quota", 1, func(int) string { return "/search" }},
		{"random paths", 60, func(i int) string { return "/x" + fmt.Sprint(i) }},
	} {
		b.Run(c.name, func(b *testing.B) {
			l := New(Options{ClientQuota: c.quota})
			paths, clients := make([]string, 1024), make([]string, 1024)
			for i := range paths {
				paths[i], clients[i] = c.path(i), ip(i)
			}
			warm := *form
			for _, addr := range clients {
				warm.RemoteAddr = addr
				l.Observe("GET", "/search", &warm, true)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				p := *form
				for i := 0; pb.Next(); i++ {
					p.RemoteAddr = clients[i%1024]
					l.Observe("GET", paths[i%1024], &p, true)
				}
			})
			b.ReportMetric(float64(l.dropped.Load())/float64(b.N), "dropped/op")
		})
	}
}
