package apiaware

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Spec is a loaded OpenAPI description. After loading it is only read, so any number of
// goroutines may use it.
type Spec struct {
	// Warnings lists what the document says and Validate does not check.
	Warnings []string

	// AllowUnknownQuery stops query parameters that the document does not mention from
	// being findings. Set it before the first Validate.
	AllowUnknownQuery bool

	routes routes
}

// operation is one method of one path.
type operation struct {
	params []*param
	query  map[string]bool // names of query parameters that are allowed without a check
	body   *requestBody
}

type requestBody struct {
	required bool
	media    []mediaType // most specific first
}

type mediaType struct {
	name   string // "application/json", "text/*" or "*/*"
	schema *schema
}

// methods maps the keys of a path item to request methods.
var methods = map[string]string{
	"get": "GET", "put": "PUT", "post": "POST", "delete": "DELETE",
	"options": "OPTIONS", "head": "HEAD", "patch": "PATCH", "trace": "TRACE",
}

// LoadOpenAPI reads an OpenAPI 3.0 or 3.1 description in JSON or YAML. It fails if the
// document contradicts the specification or refers to other documents where that matters
// for requests. What it understands but does not check is listed in Spec.Warnings.
func LoadOpenAPI(data []byte) (*Spec, error) {
	doc, err := decodeSpec(data)
	if err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	version := doc.get("openapi")
	if version == nil || version.kind != kString && version.kind != kNumber {
		return nil, errors.New("openapi: the member \"openapi\" with the version is missing")
	}
	v31 := strings.HasPrefix(version.text, "3.1")
	if !v31 && !strings.HasPrefix(version.text, "3.0") {
		return nil, fmt.Errorf("openapi: version %s is not supported, only 3.0 and 3.1", clip(version.text))
	}
	l := &loader{
		compiler: compiler{doc: doc, v31: v31, schemas: map[string]*schema{}, warned: map[string]bool{}},
		builder:  routeBuilder{index: map[string]*pathItem{}},
	}
	if err := l.paths(); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	if err := l.finish(); err != nil {
		return nil, fmt.Errorf("openapi: %w", err)
	}
	for _, p := range l.params {
		p.settle(&l.compiler)
	}
	return &Spec{Warnings: l.warnings, routes: l.builder.build(&l.compiler)}, nil
}

type loader struct {
	compiler
	builder routeBuilder
	params  []*param
}

func (l *loader) paths() error {
	servers, err := l.servers(l.doc, "#", []string{""})
	if err != nil {
		return err
	}
	paths := l.doc.get("paths")
	if paths == nil {
		l.warn("#", "no paths: every request is unknown")
		return nil
	}
	if paths.kind != kObject {
		return errors.New("#/paths: must be an object")
	}
	for i := range paths.kids {
		path := paths.kids[i].key
		if strings.HasPrefix(path, "x-") {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("#/paths: %s must begin with a slash", clip(path))
		}
		ptr := child("#/paths", path)
		if err := l.pathItem(path, &paths.kids[i].val, ptr, servers); err != nil {
			return err
		}
	}
	return nil
}

func (l *loader) pathItem(path string, n *node, ptr string, servers []string) error {
	n, ptr, err := l.resolve(n, ptr)
	if err != nil {
		return err
	}
	if n.kind != kObject {
		return fmt.Errorf("%s: must be an object", ptr)
	}
	if servers, err = l.servers(n, ptr, servers); err != nil {
		return err
	}
	shared, err := l.parameters(n.get("parameters"), child(ptr, "parameters"))
	if err != nil {
		return err
	}
	for i := range n.kids {
		key, v := n.kids[i].key, &n.kids[i].val
		method := methods[key]
		if method == "" {
			switch key {
			case "$ref", "summary", "description", "servers", "parameters":
			default:
				if !strings.HasPrefix(key, "x-") {
					l.warn(ptr, "member %s is not known", clip(key))
				}
			}
			continue
		}
		at := child(ptr, key)
		op, err := l.operation(v, at, shared)
		if err != nil {
			return err
		}
		bases, err := l.servers(v, at, servers)
		if err != nil {
			return err
		}
		for _, base := range bases {
			if err := l.builder.add(base+path, method, op); err != nil {
				return fmt.Errorf("%s: %w", ptr, err)
			}
		}
		for _, name := range templateNames(path) {
			if !slices.ContainsFunc(op.params, func(p *param) bool { return p.in == "path" && p.name == name }) {
				l.warn(at, "path parameter %s is not described and not checked", clip(name))
			}
		}
	}
	return nil
}

func (l *loader) operation(n *node, ptr string, shared []*param) (*operation, error) {
	if n.kind != kObject {
		return nil, fmt.Errorf("%s: must be an object", ptr)
	}
	op := &operation{query: map[string]bool{}}
	own, err := l.parameters(n.get("parameters"), child(ptr, "parameters"))
	if err != nil {
		return nil, err
	}
	for _, p := range shared {
		if !slices.ContainsFunc(own, p.same) {
			op.params = append(op.params, p)
		}
	}
	op.params = append(op.params, own...)
	l.securityQuery(op)
	body := n.get("requestBody")
	if body == nil {
		return op, nil
	}
	body, at, err := l.resolve(body, child(ptr, "requestBody"))
	if err != nil {
		return nil, err
	}
	op.body = &requestBody{}
	if req := body.get("required"); req != nil {
		if op.body.required, err = boolean(req, child(at, "required")); err != nil {
			return nil, err
		}
	}
	op.body.media, err = l.content(body.get("content"), child(at, "content"))
	return op, err
}

// securityQuery allows the API keys that the document expects in the query string.
func (l *loader) securityQuery(op *operation) {
	schemes := l.doc.get("components").get("securitySchemes")
	if schemes == nil {
		return
	}
	for i := range schemes.kids {
		s := &schemes.kids[i].val
		if in := s.get("in"); in != nil && in.text == "query" {
			if name := s.get("name"); name != nil {
				op.query[name.text] = true
			}
		}
	}
}

func (l *loader) content(n *node, ptr string) ([]mediaType, error) {
	if n == nil || n.kind != kObject || len(n.kids) == 0 {
		return nil, fmt.Errorf("%s: must name at least one media type", ptr)
	}
	var out []mediaType
	for i := range n.kids {
		m := mediaType{name: mediaName(n.kids[i].key)}
		v, at := &n.kids[i].val, child(ptr, n.kids[i].key)
		if v.get("encoding") != nil {
			l.warn(at, `"encoding" is not checked`)
		}
		if s := v.get("schema"); s != nil {
			var err error
			if m.schema, err = l.schema(s, child(at, "schema")); err != nil {
				return nil, err
			}
			if !isJSON(m.name) && !isForm(m.name) && !strings.Contains(m.name, "*") {
				l.warn(at, "bodies of this type are not checked against their schema")
			}
		}
		out = append(out, m)
	}
	slices.SortStableFunc(out, func(a, b mediaType) int {
		return strings.Count(a.name, "*") - strings.Count(b.name, "*")
	})
	return out, nil
}

// mediaName is a media type without parameters, in lower case.
func mediaName(s string) string {
	s, _, _ = strings.Cut(s, ";")
	return strings.ToLower(strings.TrimSpace(s))
}

func isJSON(name string) bool {
	return name == "application/json" || strings.HasSuffix(name, "+json")
}

func isForm(name string) bool {
	return name == "application/x-www-form-urlencoded" || name == "multipart/form-data"
}

func (b *requestBody) find(name string) *mediaType {
	for i, m := range b.media {
		kind, isRange := strings.CutSuffix(m.name, "/*")
		if m.name == name || isRange && (kind == "*" || strings.HasPrefix(name, kind+"/")) {
			return &b.media[i]
		}
	}
	return nil
}

// servers returns the base paths under which the API is served. Hosts are not compared.
func (l *loader) servers(n *node, ptr string, inherited []string) ([]string, error) {
	list := n.get("servers")
	if list == nil || list.kind == kArray && len(list.kids) == 0 {
		return inherited, nil
	}
	if list.kind != kArray {
		return nil, fmt.Errorf("%s/servers: must be an array", ptr)
	}
	var out []string
	for i := range list.kids {
		s := &list.kids[i].val
		url := s.get("url")
		if url == nil || url.kind != kString {
			return nil, fmt.Errorf("%s/servers/%d: has no url", ptr, i)
		}
		urls, err := expandServer(url.text, s.get("variables"))
		if err != nil {
			return nil, fmt.Errorf("%s/servers/%d: %w", ptr, i, err)
		}
		for _, u := range urls {
			if base := basePath(u); !slices.Contains(out, base) {
				out = append(out, base)
			}
		}
	}
	return out, nil
}

// expandServer fills in server variables with their default and all enumerated values.
func expandServer(url string, vars *node) ([]string, error) {
	const most = 100
	done, open := []string{}, []string{url}
	for len(open) > 0 {
		u := open[0]
		open = open[1:]
		start := strings.IndexByte(u, '{')
		end := strings.IndexByte(u[max(start, 0):], '}') + max(start, 0)
		if start < 0 || end <= start {
			done = append(done, u)
			continue
		}
		v := vars.get(u[start+1 : end])
		def := v.get("default")
		if def == nil {
			return nil, fmt.Errorf("server variable %s has no default", clip(u[start:end+1]))
		}
		values := []string{def.text}
		if enum := v.get("enum"); enum != nil {
			for i := range enum.kids {
				if t := enum.kids[i].val.text; !slices.Contains(values, t) {
					values = append(values, t)
				}
			}
		}
		for _, value := range values {
			// A value is not expanded again: braces in it would never end.
			if strings.ContainsAny(value, "{}") {
				return nil, fmt.Errorf("server variable %s has a value with braces", clip(u[start:end+1]))
			}
			open = append(open, u[:start]+value+u[end+1:])
		}
		if len(open)+len(done) > most {
			return nil, errors.New("too many combinations of server variables")
		}
	}
	return done, nil
}

// basePath is the path of a server URL without its trailing slash.
func basePath(url string) string {
	if _, rest, ok := strings.Cut(url, "://"); ok {
		url = "/" + strings.TrimPrefix(pathOf(rest), "/")
	} else if rest, ok := strings.CutPrefix(url, "//"); ok {
		url = "/" + strings.TrimPrefix(pathOf(rest), "/")
	}
	if i := strings.IndexAny(url, "?#"); i >= 0 {
		url = url[:i]
	}
	url = strings.TrimRight(strings.TrimPrefix(url, "."), "/")
	if url != "" && url[0] != '/' {
		url = "/" + url
	}
	return url
}

// pathOf drops the authority from "host/path".
func pathOf(s string) string {
	i := strings.IndexAny(s, "/?#")
	if i < 0 {
		return ""
	}
	return s[i:]
}
