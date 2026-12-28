package learn

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestSipHash(t *testing.T) {
	// Reference vectors: key 00..0f, message 00..(n-1).
	var key [16]byte
	msg := make([]byte, 15)
	for i := range key {
		key[i] = byte(i)
	}
	for i := range msg {
		msg[i] = byte(i)
	}
	for n, want := range map[int]uint64{0: 0x726fdb47dd0e0e31, 1: 0x74f839c593dc67fd,
		8: 0x93f5f5799a932462, 15: 0xa129ca6149be45e5} {
		if got := sum(newHashKey(key), msg[:n]); got != want {
			t.Errorf("%d bytes: %x, want %x", n, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		value string
		shape shape
	}{
		{"0", shapeInteger}, {"-12", shapeInteger}, {"-", shapeToken}, {"+1", shapeText},
		{"1.5", shapeNumber}, {"1.", shapeToken}, {".5", shapeToken}, {"1e5", shapeNumber},
		{"1E-300", shapeNumber}, {"1e1234", shapeToken}, {"1e", shapeToken},
		{"true", shapeBoolean}, {"FALSE", shapeBoolean}, {"fal\u017fe", shapeText},
		{"123e4567-e89b-12d3-a456-426614174000", shapeUUID},
		{"123e4567-e89b-12d3-a456-42661417400g", shapeToken},
		{"2026-12-28", shapeDate}, {"2026-12-28T10:11", shapeDateTime},
		{"2026-12-28T10:11:12.123Z", shapeDateTime}, {"2026-12-28 10:11:12+0530", shapeDateTime},
		{"2026-12-28T10:11:12+05:30", shapeDateTime}, {"2026-12-28T10:11:12+05:3", shapeText},
		{"2026-12-28T10:11:12.", shapeText}, {"2026-12-28T10:11'", shapeText},
		{"a.b+c@example.org", shapeEmail}, {"@example.org", shapeText}, {"a@", shapeText},
		{"a@b@c", shapeText}, {"a@b_c", shapeText}, {strings.Repeat("a", 65) + "@b", shapeText},
		{"abc_-.~", shapeToken}, {"a b", shapeText}, {"1\n", shapeText}, {"é", shapeText},
		{strings.Repeat("7", maxScan+1), shapeText},
	} {
		if got, _ := classify(c.value); got != c.shape {
			t.Errorf("%.40q is %s, want %s", c.value, shapeNames[got], shapeNames[c.shape])
		}
	}
	if _, got := classify("a<b\\[|\x00"); got != 1<<numClasses-1 {
		t.Errorf("classes %b", got)
	}
}

// checkPatterns verifies what suggestions rely on: a type's pattern accepts exactly the
// values whose shape the type covers.
func checkPatterns(t *testing.T, v string) {
	if v == "" || len(v) > maxScan {
		return
	}
	sh, found := classify(v)
	for _, vt := range valueTypes[:len(valueTypes)-1] {
		if got := typePatterns[vt.typ].MatchString(v); got != vt.covers.has(sh) {
			t.Errorf("%q: shape %s, pattern of %s matches: %v", v, shapeNames[sh], vt.typ, got)
		}
	}
	for c := range classes {
		if got := classPatterns[c].MatchString(v); got != (found&(1<<c) != 0) {
			t.Errorf("%q: class %s: pattern %v, bits %b", v, classes[c].name, got, found)
		}
	}
}

var typePatterns, classPatterns = func() (map[Type]*regexp.Regexp, []*regexp.Regexp) {
	m := map[Type]*regexp.Regexp{}
	for _, vt := range valueTypes[:len(valueTypes)-1] {
		m[vt.typ] = regexp.MustCompile(`(?sm)\A` + vt.typ.pattern(0) + `\z`)
	}
	var cs []*regexp.Regexp
	for _, c := range classes {
		cs = append(cs, regexp.MustCompile("["+c.set+"]"))
	}
	return m, cs
}()

func FuzzClassify(f *testing.F) {
	for _, s := range []string{"1", "-1.5e-3", "true", "2026-12-28T10:11:12.5+01:00", "a@b.c", "x y",
		"123e4567-e89b-12d3-a456-426614174000", "1\n2", "<\x00>", "\xff"} {
		f.Add(s)
	}
	f.Fuzz(checkPatterns)
}

func TestPatternLimits(t *testing.T) {
	for _, vt := range valueTypes[:len(valueTypes)-1] {
		if !vt.typ.variableLength() {
			continue
		}
		re := regexp.MustCompile(`\A` + vt.typ.pattern(256) + `\z`)
		v := strings.Repeat("1", 256)
		if vt.typ == Email {
			v = "a@" + v
		}
		if !re.MatchString(v) || re.MatchString(v+"1") {
			t.Errorf("%s does not stop at the limit", vt.typ)
		}
	}
}

func TestSplitPath(t *testing.T) {
	for _, c := range []struct{ path, want string }{
		{"/", "/"}, {"/users", "/users"}, {"/users/", "/users"}, {"/users/42", "/users/{id}"},
		{"/users/42/posts/7?x=/y", "/users/{id}/posts/{id2}"},
		{"/o/123E4567-e89b-12d3-a456-426614174000", "/o/{id}"},
		{"/c/da39a3ee5e6b4b0d", "/c/{id}"}, {"/c/deadbeef", "/c/deadbeef"},
		{"/t/dQw4w9WgXcQ_aB3-xYz01", "/t/{id}"}, {"/t/01ARZ3NDEKTSV4RRFFQ69G5FAV", "/t/{id}"},
		{"/blog/how-to-build-a-firewall-in-2026", "/blog/how-to-build-a-firewall-in-2026"},
		{"/blog/internationalization", "/blog/internationalization"},
		{"", ""}, {"users", ""}, {"//", ""}, {"//users", ""}, {"/a//b", ""}, {"/users//", ""},
		{"/a/../b", ""}, {"/./b", ""}, {"/" + strings.Repeat("a/", 17), ""},
		{"/" + strings.Repeat("a", maxPathLen), ""},
	} {
		var buf [maxSegments]segment
		segs, ok := splitPath(c.path, buf[:])
		if ok != (c.want != "") || ok && template(segs) != c.want {
			t.Errorf("%.40q: %v %q, want %q", c.path, ok, template(segs), c.want)
		}
	}
}

func TestSelector(t *testing.T) {
	for _, c := range []struct {
		name string
		json bool
		want string
	}{
		{"id", false, "ARGS:id"}, {"json.user.id", true, "ARGS:json.user.id"},
		{"json.items.[].id", true, "ARGS:/^json[.]items[.][0-9]+[.]id$/"},
		{"filter[a.b]", false, "ARGS:/^filter[[]a[.]b[]]$/"},
		{"tags[]", false, "ARGS:/^tags[[][]]$/"},
		{"q:user.id", false, "ARGS:/^q[:]user[.]id$/"},
		{"", false, ""}, {"a b", false, ""}, {`a"b`, false, ""}, {"a'b", false, ""}, {"a|b", false, ""},
		{"a,b", false, ""}, {"/a/", false, ""}, {`a\b`, false, ""}, {"%{tx.x}", false, ""}, {"é", false, ""},
		{strings.Repeat("a", 129), false, ""},
	} {
		got, err := selector("ARGS", c.name, c.json)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%q: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

func FuzzRuleText(f *testing.F) {
	f.Add("GET", "users", "id", "asc", "message", true, uint16(3))
	f.Add("GET", `a"b`, "a|b", "x", "'", false, uint16(0))
	f.Add("POST", "a\nSecRuleEngine Off", "%{tx.0}", "a\\", "\\", true, uint16(9))
	f.Add("PUT", "a.b+c", "filter[a.b]", "desc", "m", false, uint16(300))
	f.Fuzz(func(t *testing.T, method, lit, name, enum, msg string, json bool, limit uint16) {
		sel, err := selector("ARGS", name, json)
		if err != nil {
			return
		}
		path := []segment{{lit}, {}}
		analyses := []analysis{{typ: Token, limit: int(limit), empty: json}, {typ: Integer, limit: int(limit)}}
		if isIdentifier(enum) {
			analyses = append(analyses, analysis{typ: Enum, enum: []string{enum, "other"}})
		}
		for _, a := range analyses {
			spec := ruleSpec{id: 5, method: method, path: path, variable: sel, operator: a.valuePattern(),
				trans: "t:none", msg: msg, except: [][]segment{{{lit}, {"me"}}}}
			text, err := spec.text()
			if err != nil {
				return
			}
			r, err := parseRule(text)
			if err != nil {
				t.Fatalf("%v in\n%s", err, text)
			}
			bad := "' or 1=1--"
			if lit == "" { // a parameter
				lit = "x"
			}
			concrete := strings.ReplaceAll(name, anyIndex, "0")
			if !json {
				concrete = name
			}
			if !json || !strings.Contains(name, anyIndex) {
				if !r.fires(method, "/"+lit+"/7", concrete, bad) {
					t.Fatalf("does not fire on its own endpoint %q %q:\n%s", lit, concrete, text)
				}
			}
			if r.fires(method, "/"+lit+"/me", concrete, bad) || r.fires(method, "/"+lit+"/7/8", concrete, bad) {
				t.Fatalf("fires on another endpoint:\n%s", text)
			}
		}
	})
}

func TestOverlaps(t *testing.T) {
	path := func(s string) []segment {
		var buf [maxSegments]segment
		segs, _ := splitPath(strings.ReplaceAll(s, "*", "1"), buf[:])
		return segs
	}
	all := [][]segment{path("/users/*"), path("/users/me"), path("/users"), path("/*/me"), path("/*/*"), path("/a/*")}
	for _, c := range []struct {
		of, want string
	}{
		{"/users/*", "[/users/me]"}, {"/users/me", "[]"}, {"/*/me", "[/users/{id} /users/me /a/{id}]"},
		{"/*/*", "[/users/{id} /users/me /{id}/me /a/{id}]"},
	} {
		got, _ := overlaps(path(c.of), all)
		names := []string{}
		for _, g := range got {
			names = append(names, template(g))
		}
		if fmt.Sprint(names) != c.want {
			t.Errorf("%s: %v, want %s", c.of, names, c.want)
		}
	}
}
