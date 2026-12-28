package apiaware

import (
	"regexp"
	"strings"
	"testing"

	"github.com/naveenchander30/thyreos/internal/fields"
)

// ordinary matches what may disappear: ignored characters, punctuation, and names.
var ordinary = regexp.MustCompile(`[ \t\r\n,{}()\[\]:!$@=.#"_0-9A-Za-z]+`)
var words = regexp.MustCompile(`[_0-9A-Za-z]+`)

// FuzzRewriteLosesNothing checks from the outside, without the lexer, that whatever
// disappears from a document is syntax or ordinary names.
func FuzzRewriteLosesNothing(f *testing.F) {
	for _, s := range []string{
		`{ user(id:1) { name __typename } }`, introspection, `{a(x:"' or 1=1 --")}`, "{a #<script>\n}", `{a(x:"""<b>""",y:-1.5e+7)}`,
		`query($a:[I!]!={k:"v"} @d){...F} fragment F on __proto__{b}`, `{a(x:"\u0027\\")}`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		p := jsonArgs("json.query", doc)
		findings := Rewrite(p, "/graphql", GraphQLOptions{})
		if len(findings) > maxFindings {
			t.Fatal("too many findings")
		}
		if len(p.ArgsPost) == 1 && p.ArgsPost[0].Value == doc {
			return
		}
		var all strings.Builder
		for _, f := range p.ArgsPost {
			all.WriteString(f.Value + "\n")
		}
		shown := all.String()
		for _, w := range words.FindAllString(doc, -1) {
			if len(w) > maxNameLen && !strings.Contains(shown, w) && !strings.Contains(doc, `\`) {
				t.Fatalf("name %q is hidden", w)
			}
			if isDigit(w[0]) && !strings.Contains(shown, w) && !strings.Contains(doc, `\`) {
				t.Fatalf("number %q is hidden", w)
			}
		}
		if strings.Contains(doc, `\`) {
			return // decoded; FuzzRewriteShowsValue covers this
		}
		for _, r := range ordinary.ReplaceAllString(doc, "") {
			if n := strings.Count(doc, string(r)); strings.Count(shown, string(r)) < n {
				t.Fatalf("%q occurs %d times in %q but not in %q", r, n, doc, shown)
			}
		}
	})
}

// FuzzRewriteShowsValue puts any text into each position and looks for it afterwards.
func FuzzRewriteShowsValue(f *testing.F) {
	f.Add("' or 1=1 --", uint8(0))
	f.Add("<script>\\u0041\"\"\"", uint8(3))
	f.Add("a\nb\x00\xff", uint8(5))
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`)
	f.Fuzz(func(t *testing.T, text string, where uint8) {
		var doc string
		switch where % 8 {
		case 0:
			doc = `{a(x:"` + quote.Replace(text) + `")}`
		case 1:
			doc = `query($v:S="` + quote.Replace(text) + `"){a}`
		case 2:
			doc = `{a(x:"""` + text + `""")}`
		case 3:
			doc = `{a #` + text + "\n}"
		case 4:
			doc = `{a(x:"` + text + `")}`
		case 5:
			doc = text + `{a}`
		case 6:
			doc = `{a` + text + `}`
		case 7:
			doc = `{a(x:{k:[` + text + `]})}`
		}
		p := jsonArgs("json.query", doc)
		Rewrite(p, "/graphql", GraphQLOptions{})
		if len(p.ArgsPost) == 1 && p.ArgsPost[0].Value == doc {
			return
		}
		if where%8 > 1 {
			return // may be syntax; FuzzRewriteLosesNothing covers this
		}
		if len(p.ArgsPost) != 1 || p.ArgsPost[0].Value != text {
			t.Fatalf("%q became %q", text, show(p.ArgsPost))
		}
	})
}

// FuzzRewriteRequest feeds arbitrary argument lists.
func FuzzRewriteRequest(f *testing.F) {
	f.Add("query", "{a}", "variables", `{"a":[1,"x"]}`, "json.query", "{a}", uint8(1), "/graphql")
	f.Add("operations", `[{"query":"{a}"}]`, "json.0.query", "{b}", "json.x", "", uint8(4), "/graphql")
	f.Fuzz(func(t *testing.T, n1, v1, n2, v2, n3, v3 string, origin uint8, path string) {
		p := &fields.Parsed{
			ArgsGet:  []fields.Field{{Name: n1, Value: v1, Origin: fields.FromQuery}, {Name: n2, Value: v2, Origin: fields.FromQuery}},
			ArgsPost: []fields.Field{{Name: n3, Value: v3, Origin: fields.Origin(origin % 9)}, {Name: n1, Value: v2, Origin: fields.FromMultipart}},
		}
		n := len(p.ArgsGet) + len(p.ArgsPost)
		Rewrite(p, path, GraphQLOptions{})
		if got := len(p.ArgsGet) + len(p.ArgsPost); got > n+1200 {
			t.Fatalf("%d fields", got)
		}
	})
}
