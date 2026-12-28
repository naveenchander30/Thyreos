package apiaware

import (
	"fmt"
	"slices"
	"strings"
)

// param is a compiled parameter object.
type param struct {
	name, in   string
	required   bool
	allowEmpty bool
	explode    bool
	separator  string // between the values of an array or object that is not exploded
	json       bool   // the value is a JSON text
	unchecked  bool   // the style is not supported; only presence is checked
	deep       bool   // deepObject: arrives as name[member]
	schema     *schema

	array, object, scalar bool // what the schema lets the value be
	open                  bool // an object that accepts members it does not name
}

func (p *param) same(o *param) bool {
	return p.in == o.in && (p.name == o.name || p.in == "header" && strings.EqualFold(p.name, o.name))
}

func (p *param) String() string { return p.in + " parameter " + clip(p.name) }

func (l *loader) parameters(n *node, ptr string) ([]*param, error) {
	if n == nil {
		return nil, nil
	}
	if n.kind != kArray {
		return nil, fmt.Errorf("%s: must be an array", ptr)
	}
	var out []*param
	for i := range n.kids {
		v, at, err := l.resolve(&n.kids[i].val, child(ptr, fmt.Sprint(i)))
		if err != nil {
			return nil, err
		}
		p, err := l.parameter(v, at)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		if slices.ContainsFunc(out, p.same) {
			return nil, fmt.Errorf("%s: %s is described twice", at, p)
		}
		out = append(out, p)
		l.params = append(l.params, p)
	}
	return out, nil
}

// parameter compiles one parameter; it returns nil for those the specification says to
// ignore.
func (l *loader) parameter(n *node, ptr string) (*param, error) {
	name, in := n.get("name"), n.get("in")
	if name == nil || in == nil || name.kind != kString || in.kind != kString {
		return nil, fmt.Errorf("%s: a parameter needs \"name\" and \"in\"", ptr)
	}
	p := &param{name: name.text, in: in.text}
	style := "simple"
	switch p.in {
	case "path":
	case "header":
		switch strings.ToLower(p.name) {
		case "accept", "content-type", "authorization":
			return nil, nil
		}
	case "query", "cookie":
		style = "form"
	default:
		return nil, fmt.Errorf("%s: unknown location %s", ptr, clip(p.in))
	}
	for key, to := range map[string]*bool{"required": &p.required, "allowEmptyValue": &p.allowEmpty} {
		if v := n.get(key); v != nil {
			var err error
			if *to, err = boolean(v, child(ptr, key)); err != nil {
				return nil, err
			}
		}
	}
	if v := n.get("style"); v != nil {
		style = v.text
	}
	p.explode = style == "form"
	if v := n.get("explode"); v != nil {
		var err error
		if p.explode, err = boolean(v, child(ptr, "explode")); err != nil {
			return nil, err
		}
	}
	switch style {
	case "form", "simple":
		p.separator = ","
	case "spaceDelimited":
		p.separator = " "
	case "pipeDelimited":
		p.separator = "|"
	default:
		p.unchecked, p.deep = true, style == "deepObject"
		l.warn(ptr, "style %s is not supported; only the presence of the parameter is checked", clip(style))
	}
	return p, l.parameterSchema(p, n, ptr)
}

func (l *loader) parameterSchema(p *param, n *node, ptr string) (err error) {
	if s := n.get("schema"); s != nil {
		p.schema, err = l.schema(s, child(ptr, "schema"))
		return err
	}
	content := n.get("content")
	if content == nil || content.kind != kObject || len(content.kids) != 1 {
		return fmt.Errorf("%s: a parameter needs either a schema or one content type", ptr)
	}
	m := &content.kids[0]
	if !isJSON(mediaName(m.key)) {
		p.unchecked = true
		l.warn(ptr, "content type %s of a parameter is not checked", clip(m.key))
		return nil
	}
	p.json = true
	if s := m.val.get("schema"); s != nil {
		p.schema, err = l.schema(s, child(child(child(ptr, "content"), m.key), "schema"))
	}
	return err
}

// settle derives how to read the value once all schemas are complete.
func (p *param) settle(c *compiler) {
	if p.schema == nil {
		p.scalar = true
		return
	}
	p.array, p.object, p.scalar = p.schema.shape()
	p.open = p.object && !p.schema.closed()
	if p.object && p.in == "query" && p.explode && p.open && !p.unchecked && !p.json {
		c.warn("#/paths", "%s accepts any member, so unknown query parameters are not reported there", p)
	}
}

// shape says whether a value written as text is to be read as an array, object or scalar.
func (s *schema) shape() (array, object, scalar bool) {
	if s.mask == isAnyType {
		array = s.some(func(s *schema) bool { return s.items != nil || s.prefix != nil })
		object = !array && s.some(func(s *schema) bool { return s.props != nil })
		return array, object, !array && !object
	}
	array = s.mask&isArray != 0
	object = !array && s.mask&isObject != 0
	return array, object, s.mask&(isScalar&^isNull) != 0
}

// some reports whether f holds for s or a schema that applies to the same value. Schemas
// may share parts, so each is visited once.
func (s *schema) some(f func(*schema) bool) bool {
	if f(s) {
		return true
	}
	seen := map[*schema]bool{s: true}
	var visit func(*schema) bool
	visit = func(s *schema) bool {
		found := false
		s.inPlace(func(sub *schema) {
			if !found && !seen[sub] {
				seen[sub] = true
				found = f(sub) || visit(sub)
			}
		})
		return found
	}
	return visit(s)
}

// closed reports whether members that are not named are refused.
func (s *schema) closed() bool {
	return s.some(func(s *schema) bool { return s.additional != nil && s.additional.never })
}

// property returns the schema of a member, looking through references and combinators.
func (s *schema) property(name string) *schema {
	if s == nil {
		return nil
	}
	var prop *schema
	s.some(func(s *schema) bool {
		prop = s.props[name]
		return prop != nil
	})
	return prop
}

// pair is a name and value from a query string or form.
type pair struct{ name, value string }

func parsePairs(s string) ([]pair, error) {
	var out []pair
	for s != "" {
		var part string
		part, s, _ = strings.Cut(s, "&")
		if part == "" {
			continue
		}
		name, value, _ := strings.Cut(part, "=")
		var err error
		if name, err = unescapePercent(name, true); err != nil {
			return nil, err
		}
		if value, err = unescapePercent(value, true); err != nil {
			return nil, err
		}
		out = append(out, pair{name, value})
	}
	return out, nil
}

func valuesOf(pairs []pair, name string) []string {
	var out []string
	for _, p := range pairs {
		if p.name == name {
			out = append(out, p.value)
		}
	}
	return out
}

func textNode(s string) node { return node{kind: kText, text: s} }

func arrayOf(values []string) node {
	n := node{kind: kArray}
	for _, v := range values {
		n.kids = append(n.kids, member{val: textNode(v)})
	}
	return n
}

// list reads an array value.
func (p *param) list(values []string) node {
	if p.explode && p.in != "path" && p.in != "header" {
		return arrayOf(values)
	}
	if values[0] == "" {
		return node{kind: kArray}
	}
	return arrayOf(strings.Split(values[0], p.separator))
}

// members reads an object value that sits in one text: "a,1,b,2", or "a=1,b=2" if exploded.
func (p *param) members(value string) (node, bool) {
	n := node{kind: kObject}
	if value == "" {
		return n, true
	}
	parts := strings.Split(value, p.separator)
	if p.explode {
		for _, part := range parts {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				return n, false
			}
			n.kids = append(n.kids, member{k, textNode(v)})
		}
		return n, true
	}
	if len(parts)%2 != 0 {
		return n, false
	}
	for i := 0; i < len(parts); i += 2 {
		n.kids = append(n.kids, member{parts[i], textNode(parts[i+1])})
	}
	return n, true
}
