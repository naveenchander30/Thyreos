package operator

import (
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	"github.com/corazawaf/coraza-coreruleset/crs/v4"
	"go.yaml.in/yaml/v3"

	"github.com/naveenchander30/thyreos/internal/transform"
)

type crsRule struct {
	name, arg string
	negated   bool
}

func crsFiles(tb testing.TB) fs.FS {
	tb.Helper()
	files, err := fs.Sub(crs.FS, "@owasp_crs")
	if err != nil {
		tb.Fatal(err)
	}
	return files
}

// crsRules returns every operator in the Core Rule Set, one entry per use.
func crsRules(tb testing.TB) []crsRule {
	tb.Helper()
	operator := regexp.MustCompile(`"(!?)@(\w+)(?: ((?:[^"\\]|\\.)*))?"`)
	names, err := fs.Glob(crs.FS, "@owasp_crs/*.conf")
	if err != nil || len(names) == 0 {
		tb.Fatal("no rule files", err)
	}
	var rules []crsRule
	for _, name := range names {
		data, err := fs.ReadFile(crs.FS, name)
		if err != nil {
			tb.Fatal(err)
		}
		for line := range strings.Lines(string(data)) {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range operator.FindAllStringSubmatch(line, -1) {
				rules = append(rules, crsRule{m[2], strings.ReplaceAll(m[3], `\"`, `"`), m[1] != ""})
			}
		}
	}
	return rules
}

// crsValues returns every string in the inputs of the Core Rule Set's regression tests, as
// written and URL-decoded, and the parts of query strings and forms.
var crsValues = sync.OnceValues(func() ([]string, error) {
	decode, _ := transform.Lookup("urlDecodeUni")
	seen := map[string]bool{}
	var values []string
	add := func(s string) {
		for _, v := range []string{s, decode(s)} {
			if v != "" && !seen[v] {
				seen[v] = true
				values = append(values, v)
			}
		}
	}
	var walk func(n *yaml.Node, input bool)
	walk = func(n *yaml.Node, input bool) {
		if n.Kind == yaml.ScalarNode && input {
			add(n.Value)
			for _, part := range strings.FieldsFunc(n.Value, func(r rune) bool { return strings.ContainsRune("?&=\n", r) }) {
				add(part)
			}
		}
		for i, c := range n.Content {
			walk(c, input || n.Kind == yaml.MappingNode && i%2 == 1 && n.Content[i-1].Value == "input")
		}
	}
	err := fs.WalkDir(tests.FS, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(name, ".yaml") {
			return err
		}
		data, err := fs.ReadFile(tests.FS, name)
		if err != nil {
			return err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return err
		}
		walk(&doc, false)
		return nil
	})
	return values, err
})
