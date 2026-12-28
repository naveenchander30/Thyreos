package apiaware

import (
	"slices"
	"strings"
	"testing"
)

func BenchmarkValidateLargeArray(b *testing.B) {
	s := load(b, withSchema("3.1.0", `{"items":{"type":"integer","multipleOf":3}}`))
	req := request("POST /", "["+strings.Repeat("3,", 100_000)+"3]", "Content-Type: application/json")
	b.ReportAllocs()
	for b.Loop() {
		if got := s.Validate(req, nil); got != nil {
			b.Fatal(got)
		}
	}
}

func BenchmarkRewrite(b *testing.B) {
	for name, doc := range map[string]string{
		"small":         `{ user(id:1) { name __typename } }`,
		"introspection": introspection,
		"block string":  `{a(x:"""` + strings.Repeat("\n ", 50_000) + `""")}`,
		"escapes":       `{a(x:"` + strings.Repeat(`\n`, 50_000) + `")}`,
		"comments":      strings.Repeat("#x\n", 50_000) + "{a}",
		"broken":        "{" + strings.Repeat("a ", 40_000),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(doc)))
			base := jsonArgs("json.query", doc)
			for b.Loop() {
				p := *base
				p.ArgsPost = slices.Clone(base.ArgsPost)
				Rewrite(&p, "/graphql", GraphQLOptions{})
			}
		})
	}
}
