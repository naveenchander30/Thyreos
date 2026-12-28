package apiaware

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

func load(t testing.TB, doc string) *Spec {
	t.Helper()
	s, err := LoadOpenAPI([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// request builds a request from "METHOD target", headers as "Name: value" and a body.
func request(line, body string, headers ...string) *httpmsg.Request {
	method, uri, _ := strings.Cut(line, " ")
	r := &httpmsg.Request{Method: method, URI: uri, Proto: "HTTP/1.1", Body: []byte(body)}
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		r.Headers = append(r.Headers, httpmsg.Header{Name: name, Value: value})
	}
	return r
}

// brief writes findings as "kind field".
func brief(list []Finding) []string {
	var out []string
	for _, f := range list {
		out = append(out, strings.TrimSpace(strings.TrimPrefix(f.Kind, "openapi-")+" "+f.Field))
	}
	return out
}

func TestPetstore(t *testing.T) {
	s := load(t, petstore)
	if want := []string{`format "binary" is not checked`}; len(s.Warnings) != 2 || !strings.HasSuffix(s.Warnings[0], want[0]) {
		t.Errorf("warnings: %q", s.Warnings)
	}
	const js, form = "Content-Type: application/json", "Content-Type: application/x-www-form-urlencoded"
	tests := []struct {
		line, body string
		headers    []string
		want       []string
	}{
		{"GET /v1/pets", "", nil, nil},
		{"GET /v2/pets?limit=100&status=sold&status=available&ids=1,2,3&since=2024-02-29&empty=&api_key=k", "", nil, nil},
		{"GET http://eu.example.com/internal/pets", "", nil, nil},
		{"HEAD /v1/pets", "", nil, nil},
		{"GET /pets", "", nil, []string{"path"}},
		{"GET /v3/pets", "", nil, []string{"path"}},
		{"GET /v1/pets/", "", nil, []string{"path"}},
		{"GET /v1//pets", "", nil, []string{"path"}},
		{"GET /v1/%70ets", "", nil, nil},
		{"GET /v1/pets%2Fmine", "", nil, []string{"path"}},
		{"GET /v1/pets/%zz", "", nil, []string{"path"}},
		{"GET /v1/pets/..", "", nil, []string{"path"}},
		{"GET /v1/pets/%2e%2e", "", nil, []string{"path"}},
		{"OPTIONS *", "", nil, nil},
		{"OPTIONS /v1/pets", "", nil, []string{"method"}},
		{"OPTIONS /v1/pets", "", []string{"Origin: https://a.example", "Access-Control-Request-Method: POST"}, nil},
		{"PATCH /v1/pets", "", nil, []string{"method"}},
		{"get /v1/pets", "", nil, []string{"method"}},
		{"DELETE /v1/pets/mine", "", nil, []string{"method"}},
		{"DELETE /v1/pets/5", "", nil, nil},
		{"DELETE /v1/pets/x", "", nil, []string{"parameter petId"}},
		{"GET /v1/pets/mine", "", nil, nil},
		{"GET /v1/pets/0", "", []string{"x-tags: abc,de"}, []string{"parameter petId"}},
		{"GET /v1/pets/1", "", nil, []string{"parameter X-Tags"}},
		{"GET /v1/pets/1", "", []string{"X-Tags: abc,defg"}, []string{"parameter X-Tags.1"}},
		{"GET /v1/pets/1", "", []string{"X-Tags: abc", "X-Tags: defg"}, []string{"parameter X-Tags.1"}},
		{"GET /v1/pets", "", []string{"X-Trace: nope"}, []string{"parameter X-Trace"}},
		{"GET /v1/pets", "", []string{"X-Trace: 123e4567-e89b-12d3-a456-426614174000"}, nil},
		{"GET /v1/pets?limit=0", "", nil, []string{"parameter limit"}},
		{"GET /v1/pets?limit=1%20or%201=1", "", nil, []string{"parameter limit"}},
		{"GET /v1/pets?limit=1&limit=2", "", nil, []string{"parameter limit"}},
		{"GET /v1/pets?status=sold&status=x", "", nil, []string{"parameter status.1"}},
		{"GET /v1/pets?status=sold&status=sold&status=sold", "", nil, []string{"parameter status"}},
		{"GET /v1/pets?ids=1,x", "", nil, []string{"parameter ids.1"}},
		{"GET /v1/pets?since=2023-02-29", "", nil, []string{"parameter since"}},
		{"GET /v1/pets?x=1&x=2&y", "", nil, []string{"unknown-parameter x", "unknown-parameter y"}},
		{"GET /v1/pets?limit=%", "", nil, []string{"parameter"}},
		{"GET /v1/pets?filter=%7B%22q%22:%22a%22%7D", "", nil, nil},
		{"GET /v1/pets?filter=%7B%22z%22:1%7D", "", nil, []string{"parameter filter"}},
		{"GET /v1/pets?filter=%7B", "", nil, []string{"parameter filter"}},
		{"GET /v1/pets", "x", nil, []string{"body"}},

		{"POST /v1/pets", `{"name":"Rex","price":12.34,"nick":null,"kind":{"bark":true},"tags":["a","b"],"parent":{"name":"Max"}}`, []string{js}, nil},
		{"POST /v1/pets", `{"name":"Rex"}`, []string{"content-type: Application/JSON; charset=utf-8"}, nil},
		{"POST /v1/pets", ``, []string{js}, []string{"body"}},
		{"POST /v1/pets", `{"name":"Rex"}`, nil, []string{"content-type content-type"}},
		{"POST /v1/pets", `{"name":"Rex"}`, []string{js, js}, []string{"content-type content-type"}},
		{"POST /v1/pets", `{"name":"Rex"}`, []string{"Content-Type: text/plain"}, []string{"content-type content-type"}},
		{"POST /v1/pets", `{"name":"Rex"`, []string{js}, []string{"body json"}},
		{"POST /v1/pets", `{"name":"Rex","name":"Max"}`, []string{js}, []string{"duplicate-member json.name"}},
		{"POST /v1/pets", `{"name":"Rex","parent":{"name":"a","name":"b"}}`, []string{js}, []string{"duplicate-member json.parent.name"}},
		{"POST /v1/pets", `{"name":"Rex","name":5}`, []string{js}, []string{"duplicate-member json.name", "body json.name"}},
		{"POST /v1/pets", `{"price":0,"admin":true,"nick":5}`, []string{js}, []string{"body json", "body json.price", "body json", "body json.nick"}},
		{"POST /v1/pets", `{"name":"Rex","price":0.001}`, []string{js}, []string{"body json.price"}},
		{"POST /v1/pets", `{"name":"Rex","kind":{"bark":true,"meow":1}}`, []string{js}, []string{"body json.kind"}},
		{"POST /v1/pets", `{"name":"Rex","kind":{}}`, []string{js}, []string{"body json.kind"}},
		{"POST /v1/pets", `{"name":"Rex","tags":["a","a",1]}`, []string{js}, []string{"body json.tags", "body json.tags.2"}},
		{"POST /v1/pets", `{"name":"Rex","parent":{"name":"Max","parent":{"name":""}}}`, []string{js}, []string{"body json.parent.parent.name"}},
		{"POST /v1/pets", strings.Repeat("[", 300) + strings.Repeat("]", 300), []string{js}, []string{"limit"}},

		{"POST /v1/login", `user=al&age=5&roles=a&roles=b`, []string{form}, nil},
		{"POST /v1/login", `user=a&age=x&roles=c&extra=1`, []string{form}, []string{"body user", "body age", "body roles.0", "body"}},
		{"POST /v1/login", `user=al&user=bo`, []string{form}, []string{"body user"}},
		{"POST /v1/login", `age=5`, []string{form}, []string{"body"}},
		{"POST /v1/login", `user=%zz`, []string{form}, []string{"body"}},

		{"PUT /v1/pets/1/photo.png", `x`, []string{"Content-Type: image/png"}, nil},
		{"PUT /v1/pets/1/photo.gif", `x`, []string{"Content-Type: image/png"}, []string{"parameter ext"}},
		{"PUT /v1/pets/1/photo", ``, nil, []string{"path"}},
	}
	for _, tt := range tests {
		got := s.Validate(request(tt.line, tt.body, tt.headers...), nil)
		if !slices.Equal(brief(got), tt.want) {
			t.Errorf("%s %s\n got %v\nwant %q", tt.line, tt.body, got, tt.want)
		}
	}

	t.Run("cookies", func(t *testing.T) {
		p := &fields.Parsed{Cookies: []fields.Field{{Name: "session", Value: "deadbeef"}, {Name: "session", Value: "x'--"}, {Name: "other", Value: "1"}}}
		equal(t, "cookies", brief(s.Validate(request("GET /v1/pets", ""), p)), []string{"parameter session"})
	})
	t.Run("multipart", func(t *testing.T) {
		req := request("PUT /v1/pets/1/photo.png", "...", "Content-Type: multipart/form-data; boundary=x")
		file := func(n string) fields.Field { return fields.Field{Name: n, Value: "a.png"} }
		arg := func(n, v string) fields.Field { return fields.Field{Name: n, Value: v, Origin: fields.FromMultipart} }
		p := &fields.Parsed{BodyProcessor: "MULTIPART", Files: []fields.Field{file("file"), file("more")}, ArgsPost: []fields.Field{arg("width", "5"), arg("meta", `{"a":1}`)}}
		equal(t, "valid", brief(s.Validate(req, p)), nil)
		p = &fields.Parsed{BodyProcessor: "MULTIPART", Files: []fields.Field{file("more"), file("more"), file("evil")}, ArgsPost: []fields.Field{arg("width", "x"), arg("meta", `{"a":"b","a":1}`)}}
		equal(t, "invalid", brief(s.Validate(req, p)), []string{"duplicate-member meta.a", "body", "body", "body width", "body meta.a"})
		equal(t, "not parsed", brief(s.Validate(req, nil)), []string{"body"})
	})
	t.Run("option", func(t *testing.T) {
		s := load(t, petstore)
		s.AllowUnknownQuery = true
		equal(t, "unknown", brief(s.Validate(request("GET /v1/pets?x=1", ""), nil)), nil)
	})
	t.Run("concurrent use", func(t *testing.T) {
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for _, tt := range tests {
					s.Validate(request(tt.line, tt.body, tt.headers...), nil)
				}
			})
		}
		wg.Wait()
	})
}

func TestMessages(t *testing.T) {
	s := load(t, petstore)
	secret := strings.Repeat("s3cret", 100)
	got := s.Validate(request("POST /v1/pets", `{"name":"`+secret+`","`+secret+`":1}`, "Content-Type: application/json"), nil)
	if len(got) != 2 || got[0].Message != `request body at "name": expected at most 10 characters, got 600` {
		t.Errorf("got %q", got)
	}
	for _, f := range got {
		if len(f.Message) > 150 {
			t.Errorf("message echoes the request: %s", f.Message)
		}
	}
	got = s.Validate(request("GET /v1/pets?limit=abc", ""), nil)
	if len(got) != 1 || got[0].Message != `query parameter "limit": expected integer, got string` {
		t.Errorf("got %q", got)
	}
}

// withSchema builds a document whose POST / takes a JSON body of the given schema.
func withSchema(version, schema string) string {
	return fmt.Sprintf(`{"openapi":%q,"paths":{"/":{"post":{"requestBody":{"content":{"application/json":{"schema":%s}}}}}},
		"components":{"schemas":{"Int":{"type":"integer"},"Tree":{"type":"object","properties":{"v":{"$ref":"#/components/schemas/Int"},"kids":{"type":"array","items":{"$ref":"#/components/schemas/Tree"}}}},"a/b~c d":{"type":"null"}}}}`, version, schema)
}

func TestKeywords(t *testing.T) {
	const v30, v31 = "3.0.3", "3.1.0"
	tests := []struct {
		version, schema string
		valid, invalid  []string
	}{
		{v31, `{"type":"null"}`, []string{`null`}, []string{`0`, `""`}},
		{v31, `{"type":"boolean"}`, []string{`true`}, []string{`"true"`, `1`}},
		{v31, `{"type":"integer"}`, []string{`1`, `-0`, `1.0`, `1e3`, `10e-1`, `123456789012345678901234567890`, `0e-99999999999999999999`}, []string{`1.5`, `"1"`, `1e-1`, `1e-99999999999999999999`}},
		{v31, `{"type":"number"}`, []string{`1`, `1.5`}, []string{`"1"`, `null`}},
		{v31, `{"type":"string"}`, []string{`""`}, []string{`1`, `[]`}},
		{v31, `{"type":"array"}`, []string{`[]`}, []string{`{}`}},
		{v31, `{"type":"object"}`, []string{`{}`}, []string{`[]`}},
		{v31, `{"type":["string","null"]}`, []string{`"a"`, `null`}, []string{`1`}},
		{v30, `{"type":"string","nullable":true}`, []string{`"a"`, `null`}, []string{`1`}},
		{v30, `{"type":"string"}`, nil, []string{`null`}},
		{v31, `{"enum":["a",1,null,{"x":[1,2]}]}`, []string{`"a"`, `1.0`, `null`, `{"x":[1,2.0]}`}, []string{`"1"`, `{"x":[2,1]}`, `"b"`}},
		{v31, `{"const":{"a":1,"b":2}}`, []string{`{"b":2,"a":1}`}, []string{`{"a":1}`, `1`}},
		{v31, `{"minimum":-1.5,"maximum":1e2}`, []string{`-1.5`, `100`, `0`, `"x"`}, []string{`-1.51`, `100.0000000000000000000001`, `1e400`, `-1e400`, `1e99999999999999999999`}},
		{v31, `{"exclusiveMinimum":0,"exclusiveMaximum":10}`, []string{`0.1`, `9.99`}, []string{`0`, `-0`, `10`, `-5`}},
		{v30, `{"minimum":0,"exclusiveMinimum":true,"maximum":10,"exclusiveMaximum":false}`, []string{`0.1`, `10`}, []string{`0`, `10.1`}},
		{v31, `{"minimum":9007199254740993}`, []string{`9007199254740993`}, []string{`9007199254740992`}},
		{v31, `{"multipleOf":0.01}`, []string{`0`, `4.35`, `1e50`, `-0.07`}, []string{`0.001`, `4.355`}},
		{v31, `{"multipleOf":7}`, []string{`14`, `700000000000000000000000000007`, `7e30`}, []string{`15`, `1e30`, `3.5`}},
		{v31, `{"minLength":2,"maxLength":3}`, []string{`"ab"`, `"äöü"`, `"😀😀😀"`, `5`}, []string{`"a"`, `"abcd"`}},
		{v31, `{"pattern":"^[a-z\\u00e4]+$"}`, []string{`"aä"`, `1`}, []string{`"a1"`, `""`, `"a\n"`}},
		{v31, `{"pattern":"b"}`, []string{`"abc"`}, []string{`"ac"`}},
		{v31, `{"format":"uuid"}`, []string{`"123e4567-E89B-12d3-a456-426614174000"`, `5`}, []string{`"123e4567e89b12d3a456426614174000"`, `"123e4567-e89b-12d3-a456-42661417400g"`}},
		{v31, `{"format":"date"}`, []string{`"2024-02-29"`}, []string{`"2023-02-29"`, `"2024-2-1"`, `"2024-01-01T00:00:00Z"`}},
		{v31, `{"format":"date-time"}`, []string{`"2024-02-29T12:00:00Z"`, `"2024-02-29t12:00:00.123+01:00"`, `"2016-12-31T23:59:60Z"`}, []string{`"2024-02-29"`, `"2024-02-29T12:00:00"`, `"2024-02-29T25:00:00Z"`, `"2024-02-29T12:00:00,5Z"`, `"2024-02-29T1:00:00.0Z"`}},
		{v31, `{"format":"email"}`, []string{`"a.b+c@example.com"`, `"a@localhost"`}, []string{`"a"`, `"@b.c"`, `"a@"`, `"a b@c.de"`, `"a..b@c.de"`, `"<a@b.c>"`, `"a@b.c\r\nBcc: x@y.z"`, `"a@-b.c"`}},
		{v31, `{"format":"ipv4"}`, []string{`"10.0.0.1"`}, []string{`"10.0.0.256"`, `"010.0.0.1"`, `"::1"`, `"10.1"`}},
		{v31, `{"format":"ipv6"}`, []string{`"::1"`, `"2001:db8::1"`}, []string{`"10.0.0.1"`, `"fe80::1%eth0"`}},
		{v31, `{"format":"uri"}`, []string{`"https://example.com/a?b#c"`, `"mailto:a@b.c"`}, []string{`"/a"`, `"//a/b"`, `"https://a/<x>"`, `"http://a b"`, `"http://ä/"`}},
		{v31, `{"items":{"type":"integer"}}`, []string{`[]`, `[1,2]`, `"x"`}, []string{`[1,"2"]`}},
		{v31, `{"prefixItems":[{"type":"string"}],"items":false}`, []string{`["a"]`, `[]`}, []string{`["a",1]`, `[1]`}},
		{v31, `{"minItems":1,"maxItems":2}`, []string{`[1]`, `[1,2]`}, []string{`[]`, `[1,2,3]`}},
		{v31, `{"uniqueItems":true}`, []string{`[1,"1",[1],{"a":1}]`}, []string{`[1,1.0]`, `[{"a":1,"b":2},{"b":2,"a":1}]`}},
		{v31, `{"required":["a"]}`, []string{`{"a":null}`, `5`}, []string{`{}`, `{"b":1}`}},
		{v31, `{"properties":{"a":{"type":"integer"}}}`, []string{`{}`, `{"a":1,"b":"x"}`}, []string{`{"a":"x"}`}},
		{v31, `{"properties":{"a":{}},"additionalProperties":false}`, []string{`{"a":1}`}, []string{`{"b":1}`, `{"A":1}`}},
		{v31, `{"additionalProperties":{"type":"integer"}}`, []string{`{"x":1}`}, []string{`{"x":"1"}`}},
		{v31, `{"patternProperties":{"^x-":{"type":"integer"}},"additionalProperties":false}`, []string{`{"x-a":1}`}, []string{`{"x-a":"b"}`, `{"y":1}`}},
		{v31, `{"minProperties":1,"maxProperties":2}`, []string{`{"a":1}`}, []string{`{}`, `{"a":1,"b":1,"c":1}`}},
		{v31, `{"allOf":[{"type":"integer"},{"minimum":5}]}`, []string{`5`}, []string{`4`, `"x"`, `5.5`}},
		{v31, `{"anyOf":[{"type":"integer"},{"minLength":2}]}`, []string{`5`, `"ab"`, `null`}, []string{`"a"`}},
		{v31, `{"oneOf":[{"multipleOf":3},{"multipleOf":5}]}`, []string{`3`, `5`}, []string{`15`, `1`, `"x"`}},
		{v31, `{"not":{"type":"string"}}`, []string{`1`}, []string{`"x"`}},
		{v31, `{"$ref":"#/components/schemas/Int","minimum":5}`, []string{`5`}, []string{`4`, `"x"`}},
		{v30, `{"$ref":"#/components/schemas/Int","minimum":5}`, []string{`4`}, []string{`"x"`}},
		{v31, `{"$ref":"#/components/schemas/a~1b~0c%20d"}`, []string{`null`}, []string{`1`}},
		{v31, `{"$ref":"#/components/schemas/Tree"}`, []string{`{"v":1,"kids":[{"kids":[{"v":2}]}]}`}, []string{`{"kids":[{"kids":[{"v":"x"}]}]}`}},
		{v31, `true`, []string{`1`, `{}`}, nil},
		{v31, `false`, nil, []string{`1`, `null`}},
		{v31, `{}`, []string{`1`}, nil},
	}
	for _, tt := range tests {
		s := load(t, withSchema(tt.version, tt.schema))
		if len(s.Warnings) > 0 && !(tt.version == v30 && strings.Contains(tt.schema, "$ref")) {
			t.Errorf("%s: warnings %q", tt.schema, s.Warnings)
		}
		check := func(body string, valid bool) {
			got := s.Validate(request("POST /", body, "Content-Type: application/json"), nil)
			if (len(got) == 0) != valid {
				t.Errorf("%s with %s: %v, want valid=%v", tt.schema, body, got, valid)
			}
		}
		for _, b := range tt.valid {
			check(b, true)
		}
		for _, b := range tt.invalid {
			check(b, false)
		}
	}
}

func TestParameterStyles(t *testing.T) {
	tests := []struct {
		param          string // without name; it is "p"
		valid, invalid []string
	}{
		{`in: query, schema: {type: boolean}`, []string{"/x?p=true"}, []string{"/x?p=1", "/x?p=TRUE", "/x?p="}},
		{`in: query, schema: {type: number}`, []string{"/x?p=1.5", "/x?p=-2"}, []string{"/x?p=1,5", "/x?p=0x1", "/x?p=NaN"}},
		{`in: query, schema: {type: string, enum: ["1", "true"]}`, []string{"/x?p=1", "/x?p=true"}, []string{"/x?p=2"}},
		{`in: query, schema: {oneOf: [{type: integer}, {type: string, maxLength: 3}]}`, []string{"/x?p=5", "/x?p=12345", "/x?p=abc"}, []string{"/x?p=abcd"}},
		{`in: query, schema: {type: string, maxLength: 2}`, []string{"/x?p=a+", "/x?p=12"}, []string{"/x?p=123"}},
		{`in: query, required: true, schema: {type: string}`, []string{"/x?p="}, []string{"/x"}},
		{`in: query, style: pipeDelimited, explode: false, schema: {type: array, items: {type: integer}}`, []string{"/x?p=1|2", "/x?p=1%7C2"}, []string{"/x?p=1,2"}},
		{`in: query, style: spaceDelimited, explode: false, schema: {type: array, items: {type: integer}}`, []string{"/x?p=1%202"}, []string{"/x?p=1|2"}},
		{`in: query, schema: {anyOf: [{type: integer}, {type: array, items: {type: integer}, minItems: 2}]}`, []string{"/x?p=1", "/x?p=1&p=2"}, []string{"/x?p=a", "/x?p=1&p=a"}},
		{`in: query, schema: {type: object, additionalProperties: false, required: [a], properties: {a: {type: integer}, b: {type: array, items: {type: integer}}}}`, []string{"/x", "/x?a=1&b=1&b=2"}, []string{"/x?b=1", "/x?a=x", "/x?a=1&c=1", "/x?a=1&b=x"}},
		{`in: query, schema: {type: object, additionalProperties: {type: integer}}`, []string{"/x?a=1&c=2"}, []string{"/x?a=1&c=x"}},
		{`in: query, explode: false, schema: {type: object, properties: {a: {type: integer}}}`, []string{"/x?p=a,1,b,z"}, []string{"/x?p=a,x", "/x?p=a"}},
		{`in: query, required: true, style: deepObject, schema: {type: object}`, []string{"/x?p[a]=1&p%5Bb%5D=2"}, []string{"/x", "/x?q[a]=1"}},
	}
	for _, tt := range tests {
		s := load(t, "openapi: 3.1.0\npaths:\n  /x:\n    get:\n      parameters:\n        - {name: p, "+tt.param+"}\n")
		for _, u := range tt.valid {
			if got := s.Validate(request("GET "+u, ""), nil); len(got) > 0 {
				t.Errorf("%s: %s: %v", tt.param, u, got)
			}
		}
		for _, u := range tt.invalid {
			if got := s.Validate(request("GET "+u, ""), nil); len(got) == 0 {
				t.Errorf("%s: %s passed", tt.param, u)
			}
		}
	}
	for _, tt := range []struct {
		schema string
		valid  map[string]bool
	}{
		{`explode: false, schema: {type: array, items: {type: integer}}`, map[string]bool{"/x/1,2": true, "/x/1,a": false}},
		{`explode: true, schema: {type: object, properties: {a: {type: integer}}}`, map[string]bool{"/x/a=1,b=2": true, "/x/a=z": false, "/x/a": false}},
	} {
		s := load(t, "openapi: 3.1.0\npaths:\n  /x/{p}:\n    get:\n      parameters:\n        - {name: p, in: path, required: true, "+tt.schema+"}\n")
		for u, valid := range tt.valid {
			if got := s.Validate(request("GET "+u, ""), nil); (len(got) == 0) != valid {
				t.Errorf("%s: %s: %v", tt.schema, u, got)
			}
		}
	}
}

func TestRoutePrecedence(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("openapi: 3.0.0\npaths:\n")
	// Each path has a query parameter that names it.
	for i, p := range []string{"/{a}/{b}", "/a/{b}", "/{a}/b", "/a/b", "/a/{b}.json", "/a/x-{b}.json", "/a/{b}:{c}", "/", "/a/b/c", "/s p/%C3%A4"} {
		fmt.Fprintf(&doc, "  %q: {get: {parameters: [{name: r%d, in: query, required: true, schema: {type: string}}]}}\n", p, i)
	}
	s := load(t, doc.String())
	for path, want := range map[string]int{
		"/x/y": 0, "/a/y": 1, "/x/b": 2, "/a/b": 3, "/a/y.json": 4, "/a/x-1.json": 5, "/a/1:2": 6, "/": 7, "/a/b/c": 8, "/s%20p/ä": 9, "/a/%62": 3, "/a/.json": 1,
	} {
		if got := s.Validate(request(fmt.Sprintf("GET %s?r%d=", path, want), ""), nil); len(got) > 0 {
			t.Errorf("%s: %v", path, got)
		}
	}
	// Templates that differ in names only are one path to a request.
	s = load(t, "openapi: 3.0.0\npaths:\n  /a/{x}: {get: {}}\n  /a/{y}: {post: {}}\n")
	for _, m := range []string{"GET", "POST"} {
		equal(t, m, brief(s.Validate(request(m+" /a/1", ""), nil)), nil)
	}
	equal(t, "PUT", brief(s.Validate(request("PUT /a/1", ""), nil)), []string{"method"})
}

func TestLoadErrors(t *testing.T) {
	for name, tt := range map[string]struct{ doc, want string }{
		"empty":            {"", "empty"},
		"not YAML":         {"a: [", "yaml"},
		"no version":       {"paths: {}", "version"},
		"swagger":          {`swagger: "2.0"`, "version"},
		"3.2":              {`openapi: 3.2.0`, "not supported"},
		"duplicate YAML":   {"openapi: 3.0.0\npaths: {}\npaths: {}", "duplicate"},
		"duplicate JSON":   {`{"openapi":"3.0.0","openapi":"3.0.0"}`, "duplicate"},
		"path":             {"openapi: 3.0.0\npaths: {a: {}}", "slash"},
		"template":         {"openapi: 3.0.0\npaths: {'/{a': {get: {}}}", "not closed"},
		"remote ref":       {withSchema("3.0.0", `{"$ref":"https://evil.example/x.json#/A"}`), "leaves the document"},
		"file ref":         {withSchema("3.0.0", `{"$ref":"other.yaml"}`), "leaves the document"},
		"ref to nowhere":   {withSchema("3.0.0", `{"$ref":"#/components/schemas/Nope"}`), "points nowhere"},
		"ref to an anchor": {withSchema("3.1.0", `{"$ref":"#anchor"}`), "JSON pointer"},
		"ref to itself":    {withSchema("3.0.0", `{"$ref":"#/paths/~1/post/requestBody/content/application~1json/schema"}`), "without end"},
		"allOf itself":     {withSchema("3.0.0", `{"allOf":[{"$ref":"#/paths/~1/post/requestBody/content/application~1json/schema"}]}`), "without end"},
		"parameter ref cycle": {"openapi: 3.0.0\npaths: {/: {get: {parameters: [{$ref: '#/components/parameters/A'}]}}}\n" +
			"components: {parameters: {A: {$ref: '#/components/parameters/A'}}}", "does not end"},
		"type":              {withSchema("3.0.0", `{"type":"int"}`), "not a type"},
		"minLength":         {withSchema("3.0.0", `{"minLength":-1}`), "non-negative"},
		"multipleOf":        {withSchema("3.0.0", `{"multipleOf":0}`), "greater than 0"},
		"schema":            {withSchema("3.0.0", `5`), "must be an object"},
		"required":          {withSchema("3.0.0", `{"required":true}`), "array"},
		"parameter twice":   {"openapi: 3.0.0\npaths: {/: {get: {parameters: [{name: a, in: query, schema: {}}, {name: a, in: query, schema: {}}]}}}", "twice"},
		"parameter place":   {"openapi: 3.0.0\npaths: {/: {get: {parameters: [{name: a, in: body, schema: {}}]}}}", "unknown location"},
		"parameter, no use": {"openapi: 3.0.0\npaths: {/: {get: {parameters: [{name: a, in: query}]}}}", "schema or one content"},
		"alias to itself":   {"openapi: 3.0.0\npaths: &a {/: *a}", ""},
		"aliases multiply":  {"openapi: 3.0.0\na: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]", "too large"},
	} {
		_, err := LoadOpenAPI([]byte(tt.doc))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", name, err, tt.want)
		}
	}
}

func TestLoadWarnings(t *testing.T) {
	for doc, want := range map[string]string{
		withSchema("3.1.0", `{"if":{},"x-ok":1,"title":"t"}`):                `keyword "if" is not checked`,
		withSchema("3.1.0", `{"unevaluatedProperties":false}`):               `"unevaluatedProperties"`,
		withSchema("3.1.0", `{"typo":1}`):                                    `"typo"`,
		withSchema("3.1.0", `{"nullable":true}`):                             `does not exist in OpenAPI 3.1`,
		withSchema("3.0.0", `{"$ref":"#/components/schemas/Int","enum":[]}`): `"enum" next to $ref`,
		withSchema("3.0.0", `{"pattern":"(?=a)b"}`):                          `RE2 cannot compile`,
		withSchema("3.0.0", `{"format":"int64"}`):                            `format "int64" is not checked`,
		"openapi: 3.0.0\npaths: {'/{a}': {get: {}}}":                         `path parameter "a" is not described`,
		"openapi: 3.0.0\npaths: {'/{a}': {get: {parameters: [{name: a, in: path, required: true, style: matrix, schema: {}}]}}}": `style "matrix"`,
		"openapi: 3.0.0\npaths: {/: {post: {requestBody: {content: {text/xml: {schema: {type: object}}}}}}}":                     `not checked against their schema`,
		"openapi: 3.1.0\nwebhooks: {}": `no paths`,
	} {
		if s := load(t, doc); !slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.Contains(w, want) }) {
			t.Errorf("%s\n got %q\nwant %s", doc, s.Warnings, want)
		}
	}
	// A pattern that is not checked must not refuse anything either.
	s := load(t, withSchema("3.1.0", `{"patternProperties":{"(?=a)b":{"type":"null"}},"additionalProperties":false}`))
	equal(t, "pattern", brief(s.Validate(request("POST /", `{"z":1}`, "Content-Type: application/json"), nil)), nil)
}

func TestYAMLValues(t *testing.T) {
	s := load(t, `
openapi: 3.1.0
x-base: &base {maxLength: 10, enum: [2024-01-01, "5", 0x10, .5, 1_000, yes, true, ~]}
paths:
  /:
    post:
      requestBody:
        content:
          application/json:
            schema:
              <<: *base
              minLength: 1
`)
	for body, valid := range map[string]bool{
		`"2024-01-01"`: true, `"5"`: true, `16`: true, `0.5`: true, `1000`: true, `"yes"`: true, `true`: true, `null`: true, `5`: false, `""`: false,
	} {
		if got := s.Validate(request("POST /", body, "Content-Type: application/json"), nil); (len(got) == 0) != valid {
			t.Errorf("%s: %v", body, got)
		}
	}
	load(t, "{\n\t\"openapi\": \"3.0.0\",\n\t\"paths\": {}\n}")
}

func TestValidateIsBounded(t *testing.T) {
	post := func(s *Spec, body string) []Finding {
		return s.Validate(request("POST /", body, "Content-Type: application/json"), nil)
	}
	t.Run("alternatives that multiply", func(t *testing.T) {
		self := `{"$ref":"#/paths/~1/post/requestBody/content/application~1json/schema"}`
		s := load(t, withSchema("3.1.0", `{"anyOf":[{"items":`+self+`,"minItems":1},{"items":`+self+`,"minItems":1}],"type":"array"}`))
		equal(t, "findings", brief(post(s, strings.Repeat("[", 200)+strings.Repeat("]", 200))), []string{"limit"})
	})
	t.Run("findings", func(t *testing.T) {
		s := load(t, withSchema("3.1.0", `{"items":{"type":"integer"}}`))
		if got := post(s, "["+strings.Repeat(`"x",`, 10_000)+`"x"]`); len(got) != maxFindings {
			t.Errorf("%d findings", len(got))
		}
	})
	t.Run("large body", func(t *testing.T) {
		s := load(t, withSchema("3.1.0", `{"items":{"type":"integer","multipleOf":3}}`))
		equal(t, "valid", brief(post(s, "["+strings.Repeat("3,", 100_000)+"3]")), nil)
		equal(t, "too many values", brief(post(s, "["+strings.Repeat("3,", maxJSONNodes)+"3]")), []string{"limit"})
	})
	t.Run("one long number", func(t *testing.T) {
		s := load(t, withSchema("3.1.0", `{"multipleOf":7,"minimum":0}`))
		equal(t, "number", brief(post(s, strings.Repeat("7", 1_000_000))), nil)
	})
}
