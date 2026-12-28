package apiaware

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

// Validate compares a request with the description. It reads the request line, headers and
// body from req, so it does not matter whether Rewrite has changed p; cookies and the
// parts of multipart bodies come from p, which may be nil if there are none.
//
// The host is not compared with the servers of the description, only their base paths.
func (s *Spec) Validate(req *httpmsg.Request, p *fields.Parsed) []Finding {
	if p == nil {
		p = &fields.Parsed{}
	}
	c := &check{spec: s, req: req, parsed: p}
	c.steps = 100_000
	c.run()
	if c.exhausted {
		// The last finding must not be the one that is cut off.
		c.findings = append(c.findings[:min(len(c.findings), maxFindings-1)],
			Finding{KindOpenAPILimit, "", "the request is too complex to be checked completely"})
	}
	return c.findings
}

type check struct {
	validator
	spec   *Spec
	req    *httpmsg.Request
	parsed *fields.Parsed
	op     *operation
}

func (c *check) run() {
	target, query, _ := strings.Cut(c.req.URI, "?")
	if c.req.Method == "OPTIONS" && target == "*" {
		return
	}
	if i := strings.Index(target, "://"); i > 0 && target[0] != '/' {
		target = pathOf(target[i+3:])
	}
	path, isPath := strings.CutPrefix(target, "/")
	segments := strings.Split(path, "/")
	for i := range segments {
		var err error
		if segments[i], err = unescapePercent(segments[i], false); err != nil {
			c.report(KindOpenAPIPath, "", "path %s has %v", clip(target), err)
			return
		}
	}
	item, values := c.spec.routes.find(segments, c.req.Method)
	if item == nil || !isPath {
		c.report(KindOpenAPIPath, "", "path %s is not described", clip(target))
		return
	}
	if c.op = item.operation(c.req.Method); c.op == nil {
		if !c.preflight() {
			c.report(KindOpenAPIMethod, "", "method %s is not described for this path; expected %s", clip(c.req.Method), item.allowed())
		}
		return
	}
	c.pathParams(values)
	c.queryParams(query)
	c.headerParams()
	c.cookieParams()
	c.body()
}

// preflight recognises the question a browser asks before a cross-origin request.
// Descriptions rarely mention it.
func (c *check) preflight() bool {
	return c.req.Method == "OPTIONS" && len(c.header("Origin")) > 0 &&
		len(c.header("Access-Control-Request-Method")) > 0
}

func (c *check) header(name string) []string {
	var out []string
	for _, h := range c.req.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, strings.Trim(h.Value, " \t"))
		}
	}
	return out
}

func (c *check) pathParams(values map[string]string) {
	for _, p := range c.op.params {
		if v, ok := values[p.name]; ok && p.in == "path" {
			c.param(p, []string{v})
		}
	}
}

func (c *check) headerParams() {
	for _, p := range c.op.params {
		if p.in != "header" {
			continue
		}
		if lines := c.header(p.name); len(lines) > 0 {
			c.param(p, []string{strings.Join(lines, ",")})
		} else {
			c.missing(p)
		}
	}
}

func (c *check) cookieParams() {
	for _, p := range c.op.params {
		if p.in != "cookie" {
			continue
		}
		found := false
		for _, f := range c.parsed.Cookies {
			if f.Name == p.name {
				found = true
				// Browsers send one cookie per matching path, so repetition is normal.
				c.param(p, []string{f.Value})
			}
		}
		if !found {
			c.missing(p)
		}
	}
}

func (c *check) missing(p *param) {
	if p.required {
		c.report(KindOpenAPIParameter, p.name, "%s is required", p)
	}
}

func (c *check) queryParams(query string) {
	pairs, err := parsePairs(query)
	if err != nil {
		c.report(KindOpenAPIParameter, "", "the query string has %v", err)
		return
	}
	known := map[string]bool{}
	var objects []*param
	for _, p := range c.op.params {
		switch {
		case p.in != "query":
		case p.object && p.explode && !p.unchecked && !p.json:
			objects = append(objects, p)
		default:
			known[p.name] = true
		}
	}
	open := false
	for _, p := range objects {
		open = open || p.open
		c.explodedObject(p, pairs, known)
	}
	for _, p := range c.op.params {
		if p.in != "query" || slices.Contains(objects, p) {
			continue
		}
		values := valuesOf(pairs, p.name)
		if len(values) > 0 {
			c.param(p, values)
		} else if !(p.deep && slices.ContainsFunc(pairs, func(q pair) bool { return strings.HasPrefix(q.name, p.name+"[") })) {
			c.missing(p)
		}
	}
	if open || c.spec.AllowUnknownQuery {
		return
	}
	for _, q := range pairs {
		if known[q.name] || c.op.query[q.name] || c.ofObject(objects, q.name) {
			continue
		}
		known[q.name] = true // report it once
		c.report(KindOpenAPIUnknown, cut(q.name, maxPathLen), "query parameter %s is not described", clip(q.name))
	}
}

// ofObject reports whether a query parameter is a member of an object parameter.
func (c *check) ofObject(objects []*param, name string) bool {
	for _, p := range c.op.params {
		if p.deep && strings.HasPrefix(name, p.name+"[") {
			return true
		}
	}
	return slices.ContainsFunc(objects, func(p *param) bool { return p.schema.property(name) != nil })
}

// explodedObject checks an object whose members are query parameters of their own.
func (c *check) explodedObject(p *param, pairs []pair, others map[string]bool) {
	n := node{kind: kObject}
	seen := map[string]bool{}
	for _, q := range pairs {
		if seen[q.name] || others[q.name] || c.op.query[q.name] {
			continue
		}
		prop := p.schema.property(q.name)
		if prop == nil && !p.open {
			continue
		}
		seen[q.name] = true
		n.kids = append(n.kids, member{q.name, c.formValue(prop, q.name, valuesOf(pairs, q.name), KindOpenAPIParameter)})
	}
	if len(n.kids) == 0 {
		c.missing(p)
		return
	}
	c.start(KindOpenAPIParameter, p.String(), "")
	c.value(p.schema, &n, nil)
}

// param checks a parameter that is present; values holds one text per occurrence.
func (c *check) param(p *param, values []string) {
	if p.unchecked || p.schema == nil && !p.json {
		return
	}
	c.start(KindOpenAPIParameter, p.String(), p.name)
	repeatable := p.array && p.explode && p.in == "query" && !p.json
	if len(values) > 1 && !repeatable {
		c.fail(nil, "expected one value, got %d", len(values))
		return
	}
	if values[0] == "" && p.allowEmpty {
		return
	}
	var n node
	switch {
	case p.json:
		doc, err := decodeJSON([]byte(values[0]))
		if err != nil {
			c.fail(nil, "expected JSON: %v", err)
			return
		}
		c.duplicates(doc, p.name)
		if n = doc.root; p.schema == nil {
			return
		}
	case p.scalar && len(values) == 1 && (!p.array && !p.object || c.accepts(p.schema, textNode(values[0]))):
		n = textNode(values[0])
	case p.array:
		n = p.list(values)
	case p.object:
		var ok bool
		if n, ok = p.members(values[0]); !ok {
			c.fail(nil, "expected an object as names and values")
			return
		}
	default:
		n = textNode(values[0])
	}
	c.value(p.schema, &n, nil)
}

func (c *check) duplicates(doc *jsonDoc, field string) {
	for _, name := range doc.dups {
		c.report(KindOpenAPIDuplicate, joinName(field, name), "%s: a member occurs twice in one object", c.where)
	}
}

func (c *check) body() {
	b := c.op.body
	if len(c.req.Body) == 0 {
		if b != nil && b.required {
			c.report(KindOpenAPIBody, "", "a request body is required")
		}
		return
	}
	if b == nil {
		c.report(KindOpenAPIBody, "", "this operation takes no request body")
		return
	}
	types := c.header("Content-Type")
	if len(types) != 1 {
		c.report(KindOpenAPIContentType, "content-type", "expected one Content-Type header, got %d", len(types))
		return
	}
	name := mediaName(types[0])
	m := b.find(name)
	if m == nil {
		var want []string
		for _, m := range b.media {
			want = append(want, m.name)
		}
		c.report(KindOpenAPIContentType, "content-type", "content type %s is not described; expected %s", clip(name), strings.Join(want, " or "))
		return
	}
	switch {
	case isJSON(name):
		c.jsonBody(m.schema)
	case isForm(name):
		c.formBody(m.schema, name)
	}
}

func (c *check) jsonBody(s *schema) {
	c.start(KindOpenAPIBody, "request body", "json")
	doc, err := decodeJSON(c.req.Body)
	if errors.Is(err, errTooLarge) {
		c.exhausted = true
		return
	}
	if err != nil {
		c.fail(nil, "expected JSON: %v", err)
		return
	}
	c.duplicates(doc, "json")
	if s != nil {
		c.steps = min(c.steps+50*doc.nodes, 2_000_000)
		c.value(s, &doc.root, nil)
	}
}

func (c *check) formBody(s *schema, name string) {
	c.start(KindOpenAPIBody, "request body", "")
	var pairs []pair
	n := node{kind: kObject}
	if name == "multipart/form-data" {
		if c.parsed.BodyProcessor != "MULTIPART" {
			c.fail(nil, "expected a multipart body")
			return
		}
		for _, f := range c.parsed.ArgsPost {
			if f.Origin == fields.FromMultipart {
				pairs = append(pairs, pair{f.Name, f.Value})
			}
		}
		n.kids = c.files(s)
	} else {
		var err error
		if pairs, err = parsePairs(string(c.req.Body)); err != nil {
			c.fail(nil, "the form has %v", err)
			return
		}
	}
	if s == nil {
		return
	}
	c.steps = min(c.steps+50*len(pairs), 2_000_000)
	values := map[string][]string{}
	var names []string
	for _, q := range pairs {
		if values[q.name] == nil {
			names = append(names, q.name)
		}
		values[q.name] = append(values[q.name], q.value)
	}
	for _, name := range names {
		n.kids = append(n.kids, member{name, c.formValue(s.property(name), name, values[name], KindOpenAPIBody)})
	}
	c.start(KindOpenAPIBody, "request body", "")
	c.value(s, &n, nil)
}

// files turns uploaded files into members; several under one name become an array.
func (c *check) files(s *schema) []member {
	var out []member
	index := map[string]int{}
	for _, f := range c.parsed.Files {
		file := node{kind: kFile}
		i, ok := index[f.Name]
		if !ok {
			i = len(out)
			index[f.Name] = i
			m := member{f.Name, file}
			if prop := s.property(f.Name); prop != nil {
				if array, _, _ := prop.shape(); array {
					m.val = node{kind: kArray, kids: []member{{val: file}}}
				}
			}
			out = append(out, m)
			continue
		}
		if out[i].val.kind != kArray {
			out[i].val = node{kind: kArray, kids: []member{{val: out[i].val}}}
		}
		out[i].val.kids = append(out[i].val.kids, member{val: file})
	}
	return out
}

// formValue reads the values that a form gives for one name.
func (c *check) formValue(s *schema, name string, values []string, kind string) node {
	array, object := false, false
	if s != nil {
		array, object, _ = s.shape()
	}
	switch {
	case array:
		return arrayOf(values)
	case len(values) > 1:
		if s != nil {
			c.report(kind, name, "%s: expected one value, got %d", clip(name), len(values))
			return textNode(values[0])
		}
		return arrayOf(values)
	case object:
		// The default encoding of an object in a form is JSON.
		if doc, err := decodeJSON([]byte(values[0])); err == nil {
			for _, dup := range doc.dups {
				c.report(KindOpenAPIDuplicate, joinName(name, dup), "a member occurs twice in one object")
			}
			return doc.root
		}
	}
	return textNode(values[0])
}

func (c *check) report(kind, field, format string, args ...any) {
	if len(c.findings) < maxFindings {
		c.findings = append(c.findings, Finding{kind, field, fmt.Sprintf(format, args...)})
	}
}
