package apiaware

import (
	"fmt"
	"slices"
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
)

// GraphQLOptions says where GraphQL is served and what a request may cost. For every limit
// zero means the default and a negative number means no limit.
type GraphQLOptions struct {
	// Paths are the request paths that a GraphQL server answers, compared exactly except
	// for one trailing slash. Nil means /graphql, /api/graphql and /query.
	Paths []string

	MaxDepth      int // nested fields with fragments expanded; default 15
	MaxAliases    int // aliases in the request with fragments expanded; default 50
	MaxFields     int // fields in the request with fragments expanded; default 1000
	MaxBatch      int // operations in one JSON array; default 10
	MaxDirectives int // directives on one field, fragment, variable or operation; default 10

	// MaxValues bounds the fields that one request is turned into; default 1000. It cannot
	// be switched off. A request with more values is left as it is.
	MaxValues int

	// ReportIntrospection makes the use of __schema and __type a finding.
	ReportIntrospection bool
}

func (o GraphQLOptions) withDefaults() GraphQLOptions {
	if o.Paths == nil {
		o.Paths = []string{"/graphql", "/api/graphql", "/query"}
	}
	for _, l := range []struct {
		value *int
		def   int
	}{
		{&o.MaxDepth, 15}, {&o.MaxAliases, 50}, {&o.MaxFields, 1000},
		{&o.MaxBatch, 10}, {&o.MaxDirectives, 10}, {&o.MaxValues, 1000},
	} {
		if *l.value == 0 {
			*l.value = l.def
		}
	}
	if o.MaxValues < 0 {
		o.MaxValues = 1000
	}
	return o
}

func (o GraphQLOptions) servedAt(path string) bool {
	trim := func(s string) string {
		if len(s) > 1 {
			return strings.TrimSuffix(s, "/")
		}
		return s
	}
	return slices.ContainsFunc(o.Paths, func(p string) bool { return trim(p) == trim(path) })
}

// Rewrite replaces the arguments that hold GraphQL documents by one field per value that
// the client chose, so that rules judge the values and not the query language. path is the
// decoded request path. Call it once, after the body has been parsed.
//
// What disappears from the arguments is punctuation, white space, keywords and ordinary
// names of a completely parsed document. String, number and enum literals, comments and
// unusual names become fields named like "json.query:user.id", with strings decoded.
// Variables sent as JSON text are replaced by their members.
//
// Rewrite changes nothing if a document does not parse, or if servers might disagree about
// which document the request runs. On a path that is not in o.Paths the server may not be a
// GraphQL server at all, so there a document stays as it is and its values are only added.
func Rewrite(p *fields.Parsed, path string, o GraphQLOptions) []Finding {
	o = o.withDefaults()
	r := &rewriter{o: o, p: p, tokens: maxGraphQLTokens, values: o.MaxValues}
	r.sources = []*source{
		{list: p.ArgsGet, target: &p.ArgsGet, accepts: func(fields.Origin) bool { return true }},
		{list: p.ArgsPost, target: &p.ArgsPost, root: "json", accepts: isOrigin(fields.FromJSON)},
		{list: p.ArgsPost, target: &p.ArgsPost, accepts: isOrigin(fields.FromForm, fields.FromMultipart)},
	}
	if o.servedAt(path) {
		r.addEmbedded()
		for _, s := range r.sources {
			s.find()
		}
		r.served()
	} else {
		for _, s := range r.sources {
			s.find()
		}
		r.elsewhere()
	}
	return r.findings
}

func isOrigin(want ...fields.Origin) func(fields.Origin) bool {
	return func(o fields.Origin) bool { return slices.Contains(want, o) }
}

type rewriter struct {
	o        GraphQLOptions
	p        *fields.Parsed
	sources  []*source
	findings []Finding
	tokens   int // tokens left for parsing
	values   int // fields left for emitting
}

func (r *rewriter) report(kind, field, format string, args ...any) {
	if len(r.findings) < maxFindings {
		r.findings = append(r.findings, Finding{kind, field, fmt.Sprintf(format, args...)})
	}
}

// addEmbedded adds the places where only a GraphQL server looks for documents: the body of
// an application/graphql request, and the "operations" of a multipart upload.
func (r *rewriter) addEmbedded() {
	if r.p.BodyProcessor == "" && r.p.Body != "" && r.graphQLContentType() {
		r.sources = append(r.sources, &source{
			list:    []fields.Field{{Name: "query", Value: r.p.Body, Origin: fields.FromGraphQL}},
			target:  &r.p.ArgsPost,
			extra:   true,
			accepts: isOrigin(fields.FromGraphQL),
		})
	}
	for _, f := range r.p.ArgsPost {
		if f.Name != "operations" || f.Origin != fields.FromMultipart {
			continue
		}
		if list, _, ok := r.members(f.Name, f.Value); ok {
			r.sources = append(r.sources, &source{
				list: list, target: &r.p.ArgsPost, root: f.Name, extra: true,
				accepts: isOrigin(fields.FromGraphQL),
			})
		}
	}
}

func (r *rewriter) graphQLContentType() bool {
	for _, h := range r.p.Headers {
		if strings.EqualFold(h.Name, "content-type") {
			mt, _, _ := strings.Cut(h.Value, ";")
			if strings.EqualFold(strings.TrimSpace(mt), "application/graphql") {
				return true
			}
		}
	}
	return false
}

// served handles a request to a GraphQL path.
func (r *rewriter) served() {
	why := r.ambiguity()
	if why != "" {
		r.report(KindGraphQLAmbiguous, "", "%s; the request was left unchanged", why)
	}
	var total definition
	unchanged := why != ""
	for _, s := range r.sources {
		if n := len(s.elements); s.batched && r.o.MaxBatch > 0 && n > r.o.MaxBatch {
			r.report(KindGraphQLBatch, s.root, "batch of %d operations exceeds the limit of %d", n, r.o.MaxBatch)
		}
		for i, idx := range s.docs {
			f := s.list[idx]
			if strings.TrimSpace(f.Value) == "" {
				continue // a persisted query, named by its hash
			}
			doc, err := r.parse(f.Value)
			if err != nil {
				unchanged = true
				r.reportError(f.Name, err)
				continue
			}
			s.parsed[i] = doc
			sum := r.check(f.Name, doc)
			total.fields += sum.fields
			total.aliases += sum.aliases
		}
	}
	if r.o.MaxFields > 0 && total.fields > r.o.MaxFields {
		r.report(KindGraphQLFields, "", "%d fields exceed the limit of %d", total.fields, r.o.MaxFields)
	}
	if r.o.MaxAliases > 0 && total.aliases > r.o.MaxAliases {
		r.report(KindGraphQLAliases, "", "%d aliases exceed the limit of %d", total.aliases, r.o.MaxAliases)
	}
	if unchanged {
		return
	}
	// Two sources share a target, so indices must stay valid until all are decoded: each
	// source plans its replacements first.
	for _, s := range r.sources {
		r.plan(s)
	}
	if r.values < 0 {
		r.reportError("", errManyParts)
		return
	}
	r.commit()
}

// check reports the limits that hold for one document and returns its counts.
func (r *rewriter) check(name string, doc *document) definition {
	sum, cycle := doc.measure()
	if cycle {
		r.report(KindGraphQLCycle, name, "a fragment contains itself")
	}
	if r.o.MaxDepth > 0 && sum.depth > r.o.MaxDepth {
		r.report(KindGraphQLDepth, name, "query depth %d exceeds the limit of %d", sum.depth, r.o.MaxDepth)
	}
	if r.o.MaxDirectives > 0 && doc.directives > r.o.MaxDirectives {
		r.report(KindGraphQLDirectives, name, "%d directives in one place exceed the limit of %d", doc.directives, r.o.MaxDirectives)
	}
	if doc.introspection && r.o.ReportIntrospection {
		r.report(KindGraphQLIntrospection, name, "introspection of the schema")
	}
	return sum
}

func (r *rewriter) reportError(name string, err error) {
	const left = "; the request was left unchanged"
	switch err {
	case errBOM:
		r.report(KindGraphQLAmbiguous, name, "a byte order mark, which servers treat differently%s", left)
	case errNesting:
		r.report(KindGraphQLDepth, name, "nested deeper than %d levels%s", maxGraphQLNesting, left)
	case errTokens:
		r.report(KindGraphQLLimit, name, "more than %d tokens%s", maxGraphQLTokens, left)
	case errManyParts:
		r.report(KindGraphQLLimit, name, "more than %d values%s", r.o.MaxValues, left)
	default:
		r.report(KindGraphQLSyntax, name, "not a complete GraphQL document%s", left)
	}
}

// ambiguity says why servers may pick different documents, or returns "".
func (r *rewriter) ambiguity() string {
	used := 0
	for _, s := range r.sources {
		if len(s.docs) == 0 {
			continue
		}
		used++
		if s.conflict != "" {
			return s.conflict
		}
	}
	switch {
	case used > 1:
		return "more than one part of the request holds a query"
	case used == 1 && r.p.ArgsLimit:
		return "not all arguments were read"
	case used == 1 && r.p.BodyError != "":
		return "the request body is malformed"
	case used == 1 && r.p.URIError:
		return "the request target is malformed"
	}
	return ""
}

// elsewhere handles a request to any other path. Which arguments look like GraphQL is the
// client's choice there, so nothing may be hidden from the rules.
func (r *rewriter) elsewhere() {
	for _, s := range r.sources {
		for i, idx := range s.docs {
			f := s.list[idx]
			doc, err := r.parse(f.Value)
			if err != nil {
				continue
			}
			s.parsed[i] = doc
			s.replace[idx] = append([]fields.Field{f}, r.fieldsOf(f.Name, doc)...)
			r.report(KindGraphQLPath, f.Name, "a GraphQL document on a path that is not configured for GraphQL")
		}
	}
	if len(r.findings) > 0 && r.values >= 0 {
		r.commit()
	}
}

func (r *rewriter) parse(src string) (*document, error) {
	return parseGraphQL(src, &r.tokens, r.o.MaxValues)
}

func (r *rewriter) fieldsOf(name string, doc *document) []fields.Field {
	r.values -= len(doc.parts)
	if r.values < 0 {
		return nil
	}
	out := make([]fields.Field, len(doc.parts))
	for i, part := range doc.parts {
		out[i] = fields.Field{Name: name + ":" + part.name, Value: part.value, Origin: fields.FromGraphQL}
	}
	return out
}

// plan decides what replaces each field of a source.
func (r *rewriter) plan(s *source) {
	for i, idx := range s.docs {
		if s.parsed[i] != nil {
			s.replace[idx] = r.fieldsOf(s.list[idx].Name, s.parsed[i])
		}
	}
	for _, idx := range s.inputs {
		f := s.list[idx]
		if list, exact, ok := r.members(f.Name, f.Value); ok {
			if !exact {
				list = append(list, f)
			}
			s.replace[idx] = list
			continue
		}
		if len(s.docs) > 0 {
			f.Origin = fields.FromGraphQL
			s.replace[idx] = []fields.Field{f}
		}
	}
}

// members decodes a JSON object or array of objects sent as text into fields. exact is
// false if decoding lost something, and the text must stay as well.
func (r *rewriter) members(name, text string) (list []fields.Field, exact, ok bool) {
	if t := strings.TrimLeft(text, " \t\r\n"); t == "" || t[0] != '{' && t[0] != '[' {
		return nil, false, false
	}
	doc, err := decodeJSON([]byte(text))
	if err != nil {
		return nil, false, false
	}
	// Go replaces invalid UTF-8 and lone surrogates by U+FFFD.
	exact = true
	add := func(name, value string) {
		if r.values--; r.values >= 0 {
			list = append(list, fields.Field{Name: name, Value: value, Origin: fields.FromGraphQL})
		}
		exact = exact && !strings.ContainsRune(value, '\ufffd')
	}
	var walk func(n *node, name string)
	walk = func(n *node, name string) {
		if n.kind != kObject && n.kind != kArray {
			add(name, n.text)
			return
		}
		for i := range n.kids {
			key := n.kids[i].key
			if n.kind == kArray {
				key = fmt.Sprint(i)
			} else if !isIdentifier(key) {
				// Members' names are visible as names of arguments, but shortened.
				add(joinName(name, "name"), key)
			}
			walk(&n.kids[i].val, joinName(name, key))
		}
	}
	walk(&doc.root, name)
	return list, exact, true
}

func isIdentifier(s string) bool {
	if s == "" || !isNameStart(s[0]) || !ordinaryName(s) {
		return false
	}
	for i := range len(s) {
		if !isNameStart(s[i]) && !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// commit writes the planned replacements to the request.
func (r *rewriter) commit() {
	changes := map[*[]fields.Field]map[int][]fields.Field{}
	for _, s := range r.sources {
		if s.extra {
			continue
		}
		if changes[s.target] == nil {
			changes[s.target] = map[int][]fields.Field{}
		}
		for idx, list := range s.replace {
			changes[s.target][idx] = list
		}
	}
	for target, replace := range changes {
		if len(replace) > 0 {
			*target = replaced(*target, replace)
		}
	}
	for _, s := range r.sources {
		if s.extra {
			*s.target = append(slices.Clip(*s.target), replaced(s.list, s.replace)...)
		}
	}
}

func replaced(list []fields.Field, by map[int][]fields.Field) []fields.Field {
	out := make([]fields.Field, 0, len(list)+len(by))
	for i, f := range list {
		if repl, ok := by[i]; ok {
			out = append(out, repl...)
		} else {
			out = append(out, f)
		}
	}
	return out
}
