package apiaware

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// plain converts a node to what encoding/json produces.
func (n *node) plain() any {
	switch n.kind {
	case kNull:
		return nil
	case kBool:
		return n.text == "true"
	case kNumber:
		return json.Number(n.text)
	case kArray:
		out := []any{}
		for i := range n.kids {
			out = append(out, n.kids[i].val.plain())
		}
		return out
	case kObject:
		out := map[string]any{}
		for i := range n.kids {
			out[n.kids[i].key] = n.kids[i].val.plain()
		}
		return out
	}
	return n.text
}

// FuzzDecodeJSON compares the parser with encoding/json.
func FuzzDecodeJSON(f *testing.F) {
	for _, s := range []string{
		`{"a":[1,-2.5e+3,true,false,null,"x"],"b":{}}`, "[ ]", ` "\u0027\\\"\ud800" `, "[[],{},\"\xff\"]", `{"a":1,"a":2}`, `{"a\"]}":"},{"}`, "0", "[1\t,\n2 ]", `{`, `[1 2]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var want any
		wantErr := dec.Decode(&want)
		got, err := decodeJSON(data)
		if json.Valid(data) != (err == nil) && err != errTooLarge {
			t.Fatalf("%q: %v", data, err)
		}
		if err != nil || wantErr != nil {
			return
		}
		if g := got.root.plain(); !reflect.DeepEqual(g, want) {
			t.Fatalf("%q: got %#v, want %#v", data, g, want)
		}
	})
}
