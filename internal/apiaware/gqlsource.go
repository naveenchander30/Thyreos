package apiaware

import (
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
)

// source is one place in a request from which a server may read a GraphQL request.
type source struct {
	list    []fields.Field
	target  *[]fields.Field // where the result goes
	root    string          // "json" if names look like json.query; empty for plain names
	extra   bool            // list is not part of target; the result is appended
	accepts func(fields.Origin) bool

	docs     []int       // indices of documents
	parsed   []*document // parallel to docs; nil if not parsed
	inputs   []int       // indices of variables and extensions, whole or in members
	elements map[string]bool
	batched  bool // a document sits in a batch element
	conflict string
	replace  map[int][]fields.Field
}

// find locates documents and variables. Names are compared without regard to case because
// Go's encoding/json, and with it many Go servers, does the same.
func (s *source) find() {
	s.elements = map[string]bool{}
	s.replace = map[int][]fields.Field{}
	slots := map[string]int{} // documents and other values per batch element
	single, mixed := false, false
	for i, f := range s.list {
		if !s.accepts(f.Origin) {
			continue
		}
		element, key, whole := s.split(f.Name)
		if element != "" {
			s.elements[element] = true
		}
		switch {
		case strings.EqualFold(key, "query"):
			slots[element]++
			if whole {
				s.docs = append(s.docs, i)
				if element == "" {
					single = true
				} else {
					s.batched = true
				}
			}
		case strings.EqualFold(key, "variables"), strings.EqualFold(key, "extensions"):
			s.inputs = append(s.inputs, i)
		}
	}
	mixed = single && s.batched
	s.parsed = make([]*document, len(s.docs))
	for _, n := range slots {
		if n > 1 {
			s.conflict = "the request names a query more than once"
		}
	}
	if mixed {
		s.conflict = "the request is both a single query and a batch"
	}
}

// split takes a name apart into batch element, member and whether the member is a leaf.
func (s *source) split(name string) (element, key string, whole bool) {
	if s.root == "" {
		return "", name, true
	}
	rest, ok := strings.CutPrefix(name, s.root+".")
	if !ok {
		return "", "", false
	}
	key, rest, nested := strings.Cut(rest, ".")
	if key != "" && skipDigits(key, 0) == len(key) {
		element = key
		key, _, nested = strings.Cut(rest, ".")
	}
	return element, key, !nested
}
