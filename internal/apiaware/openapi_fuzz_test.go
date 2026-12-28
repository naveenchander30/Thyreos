package apiaware

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/naveenchander30/thyreos/internal/fields"
)

func FuzzLoadOpenAPI(f *testing.F) {
	f.Add([]byte(petstore))
	f.Add([]byte(withSchema("3.1.0", `{"$ref":"#/components/schemas/Tree","anyOf":[true,{"not":{}}]}`)))
	f.Fuzz(func(t *testing.T, doc []byte) {
		s, err := LoadOpenAPI(doc)
		if err != nil {
			return
		}
		s.Validate(request("POST /v1/pets?limit=1", `{"name":"x","kids":[{"v":1}]}`, "Content-Type: application/json"), nil)
		s.Validate(request("POST /", `[1,{"a":null}]`, "Content-Type: application/json"), nil)
	})
}

func FuzzValidate(f *testing.F) {
	s := load(f, petstore)
	f.Add("GET", "/v1/pets?limit=1&filter={}", "", "", "abc")
	f.Add("POST", "/v1/pets", "application/json", `{"name":"x","parent":{"price":1e9}}`, "")
	f.Add("POST", "/v1/login", "application/x-www-form-urlencoded", `user=ab&roles=a`, "")
	f.Add("PUT", "/v1/pets/1/photo.png", "multipart/form-data", `x`, `{"a":1}`)
	f.Fuzz(func(t *testing.T, method, uri, contentType, body, value string) {
		p := &fields.Parsed{
			BodyProcessor: "MULTIPART",
			Cookies:       []fields.Field{{Name: "session", Value: value}},
			ArgsPost:      []fields.Field{{Name: "meta", Value: value, Origin: fields.FromMultipart}},
			Files:         []fields.Field{{Name: value, Value: "f"}},
		}
		got := s.Validate(request(method+" "+uri, body, "Content-Type: "+contentType, "X-Tags: "+value), p)
		if len(got) > maxFindings {
			t.Fatalf("%d findings", len(got))
		}
		for _, f := range got {
			if f.Kind == "" || f.Message == "" || len(f.Message) > 700 {
				t.Fatalf("bad finding %+v", f)
			}
		}
	})
}

// FuzzDecimal compares the number arithmetic with math/big.
func FuzzDecimal(f *testing.F) {
	f.Add("1.50", "0.01")
	f.Add("-7e3", "7")
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 40 || len(b) > 40 || !json.Valid([]byte(a)) || !json.Valid([]byte(b)) {
			return
		}
		x, ok1 := parseDecimal(a)
		y, ok2 := parseDecimal(b)
		if !ok1 || !ok2 || x.exp > 300 || x.exp < -300 || y.exp > 300 || y.exp < -300 {
			return
		}
		p, _ := new(big.Rat).SetString(a)
		q, _ := new(big.Rat).SetString(b)
		if got, want := x.cmp(y), p.Cmp(q); got != want {
			t.Fatalf("%s cmp %s = %d, want %d", a, b, got, want)
		}
		if x.isInteger() != p.IsInt() || (x.key() == y.key()) != (p.Cmp(q) == 0) {
			t.Fatalf("%s, %s: integer or key is wrong", a, b)
		}
		if q.Sign() > 0 {
			if got, want := x.multipleOf(y), new(big.Rat).Quo(p, q).IsInt(); got != want {
				t.Fatalf("%s multiple of %s = %v, want %v", a, b, got, want)
			}
		}
	})
}
