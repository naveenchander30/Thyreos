package learn

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/naveenchander30/thyreos/internal/fields"
)

type apiDoc struct {
	OpenAPI string                       `yaml:"openapi"`
	Info    apiInfo                      `yaml:"info"`
	Paths   map[string]map[string]*apiOp `yaml:"paths"`
}

type apiInfo struct {
	Title       string `yaml:"title"`
	Version     string `yaml:"version"`
	Description string `yaml:"description"`
}

type apiOp struct {
	Description string                 `yaml:"description"`
	Parameters  []apiParam             `yaml:"parameters,omitempty"`
	RequestBody *apiBody               `yaml:"requestBody,omitempty"`
	Responses   map[string]apiResponse `yaml:"responses"`
}

type apiParam struct {
	Name       string     `yaml:"name"`
	In         string     `yaml:"in"`
	Required   bool       `yaml:"required"`
	AllowEmpty bool       `yaml:"allowEmptyValue,omitempty"`
	Schema     *apiSchema `yaml:"schema"`
}

type apiBody struct {
	Content map[string]apiMedia `yaml:"content"`
}

type apiMedia struct {
	Schema *apiSchema `yaml:"schema"`
}

type apiResponse struct {
	Description string `yaml:"description"`
}

type apiSchema struct {
	Type       any                   `yaml:"type,omitempty"` // string or []string
	Format     string                `yaml:"format,omitempty"`
	Pattern    string                `yaml:"pattern,omitempty"`
	Enum       []string              `yaml:"enum,omitempty"`
	MaxLength  int                   `yaml:"maxLength,omitempty"`
	AnyOf      []*apiSchema          `yaml:"anyOf,omitempty"`
	Required   []string              `yaml:"required,omitempty"`
	Properties map[string]*apiSchema `yaml:"properties,omitempty"`
	Items      *apiSchema            `yaml:"items,omitempty"`
}

// OpenAPI drafts an OpenAPI 3.1 document from the endpoints that have enough samples, clients
// and age. It is a starting point for a person: responses are not known, GraphQL values are
// left out, and JSON is rebuilt from flattened names, so a key that contains a dot appears as
// two levels, and since the type of a JSON scalar is not visible in its text, numbers and
// booleans are described as "that or a string of that form".
func (l *Learner) OpenAPI(title string) ([]byte, error) {
	profiles, _ := l.snapshot(l.ready)
	doc := apiDoc{
		OpenAPI: "3.1.0",
		Info: apiInfo{Title: title, Version: "0.0.0-draft",
			Description: "Drafted from observed traffic. Review before use."},
		Paths: map[string]map[string]*apiOp{},
	}
	for _, p := range profiles {
		path := template(p.segs)
		if doc.Paths[path] == nil {
			doc.Paths[path] = map[string]*apiOp{}
		}
		doc.Paths[path][strings.ToLower(methods[p.method])] = l.operation(p)
	}
	return yaml.Marshal(doc)
}

func (l *Learner) operation(p profile) *apiOp {
	op := &apiOp{
		Description: fmt.Sprintf("Observed in %d requests from about %d clients.", p.ep.samples, p.ep.clients.count()),
		Responses:   map[string]apiResponse{"default": {"Not observed."}},
	}
	n := 0
	for _, s := range p.segs {
		if s.isParam() {
			n++
			op.Parameters = append(op.Parameters, apiParam{Name: paramName(n), In: "path",
				Required: true, Schema: &apiSchema{Type: "string"}})
		}
	}
	keys := make([]paramKey, 0, len(p.ep.params))
	for k := range p.ep.params {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b paramKey) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.origin, b.origin), btoi(a.body)-btoi(b.body))
	})
	forms := map[string]*apiSchema{}
	var json jsonNode
	hasJSON := false
	for _, k := range keys {
		q := p.ep.params[k]
		// A name that few clients sent is as likely to be a scanner's as the application's.
		if q.crowd() < min(l.opt.MinClients, maxCrowd) {
			continue
		}
		a := q.analyze(&l.opt)
		required := q.presence(p.ep.samples) >= 1-l.opt.OutlierShare
		switch k.origin {
		case fields.FromQuery:
			op.Parameters = append(op.Parameters, apiParam{Name: k.name, In: "query",
				Required: required, AllowEmpty: a.empty, Schema: a.schema(false)})
		case fields.FromForm, fields.FromMultipart:
			media := "application/x-www-form-urlencoded"
			if k.origin == fields.FromMultipart {
				media = "multipart/form-data"
			}
			if forms[media] == nil {
				forms[media] = &apiSchema{Type: "object", Properties: map[string]*apiSchema{}}
			}
			forms[media].Properties[k.name] = a.schema(false)
			if required {
				forms[media].Required = append(forms[media].Required, k.name)
			}
		case fields.FromJSON:
			hasJSON = true
			parts := strings.Split(k.name, ".")
			json.add(parts[1:], a.schema(true))
		}
	}
	if len(forms) > 0 || hasJSON {
		op.RequestBody = &apiBody{Content: map[string]apiMedia{}}
		for media, s := range forms {
			op.RequestBody.Content[media] = apiMedia{s}
		}
		if hasJSON {
			op.RequestBody.Content["application/json"] = apiMedia{json.schema()}
		}
	}
	return op
}

// schema describes the normal values of a parameter.
func (a *analysis) schema(json bool) *apiSchema {
	s := &apiSchema{Type: "string"}
	if !a.hasValues { // only ever empty
		if json {
			s.Type = []string{"string", "null"}
		}
		return s
	}
	native := "" // the type besides string that a JSON value may have
	switch a.typ {
	case Integer, Number, Boolean:
		native = string(a.typ)
	case UUID, Email:
		s.Format = string(a.typ)
	case Date, Token:
		s.Pattern = a.anchored()
	case Enum:
		s.Enum = a.enum
	}
	if a.typ == Token || a.typ == Text {
		s.MaxLength = a.limit
	}
	if a.empty && a.typ != Text {
		// The other keywords would refuse the empty string.
		if a.typ == Enum {
			s.Enum = append([]string{""}, a.enum...)
		} else {
			s.Format, s.Pattern = "", a.anchored()
		}
	}
	if !json {
		if native != "" && !a.empty {
			s.Type = native
		}
		return s
	}
	types := []string{"string"}
	if native != "" {
		s.Pattern = a.anchored() // applies to strings only
		types = []string{native, "string"}
	}
	if a.empty && a.typ != Enum {
		types = append(types, "null")
	}
	if len(types) > 1 {
		s.Type = types
	}
	return s
}

// anchored returns the type's pattern in the dialect of JSON Schema.
func (a *analysis) anchored() string {
	p := a.typ.pattern(0)
	if a.empty {
		return "^(?:" + p + ")?$"
	}
	return "^" + p + "$"
}

// jsonNode rebuilds a document structure from flattened names.
type jsonNode struct {
	leaf  *apiSchema
	props map[string]*jsonNode
	items *jsonNode
}

func (n *jsonNode) add(path []string, leaf *apiSchema) {
	for _, key := range path {
		if key == anyIndex {
			if n.items == nil {
				n.items = &jsonNode{}
			}
			n = n.items
			continue
		}
		if n.props == nil {
			n.props = map[string]*jsonNode{}
		}
		if n.props[key] == nil {
			n.props[key] = &jsonNode{}
		}
		n = n.props[key]
	}
	n.leaf = leaf
}

func (n *jsonNode) schema() *apiSchema {
	var forms []*apiSchema
	if n.leaf != nil {
		forms = append(forms, n.leaf)
	}
	if n.props != nil {
		s := &apiSchema{Type: "object", Properties: map[string]*apiSchema{}}
		for key, child := range n.props {
			s.Properties[key] = child.schema()
		}
		forms = append(forms, s)
	}
	if n.items != nil {
		forms = append(forms, &apiSchema{Type: "array", Items: n.items.schema()})
	}
	if len(forms) == 1 {
		return forms[0]
	}
	return &apiSchema{AnyOf: forms}
}
