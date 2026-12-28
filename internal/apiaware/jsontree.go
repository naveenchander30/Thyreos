package apiaware

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type kind uint8

const (
	kNull kind = iota
	kBool
	kNumber
	kString
	kArray
	kObject
	kText // a string from a URL, header or form that may stand for any scalar
	kFile // an uploaded file
)

// node is a JSON value. Members keep their order and duplicates.
type node struct {
	kind kind
	text string // string value, number as written, "true" or "false"
	kids []member
}

// member is an object member or, with an empty key, an array element.
type member struct {
	key string
	val node
}

// get returns the member named key; the last one wins, as in most parsers.
func (n *node) get(key string) *node {
	if n == nil || n.kind != kObject {
		return nil
	}
	for i := len(n.kids) - 1; i >= 0; i-- {
		if n.kids[i].key == key {
			return &n.kids[i].val
		}
	}
	return nil
}

const (
	maxJSONDepth = 256
	maxJSONNodes = 250_000
)

var errTooLarge = errors.New("too large or too deeply nested")

// jsonDoc is a decoded document.
type jsonDoc struct {
	root  node
	nodes int
	dups  []string // names of members that occur twice in their object, at most maxFindings

	src string
	pos int
}

// decodeJSON reads one strict JSON document.
func decodeJSON(data []byte) (*jsonDoc, error) {
	if !json.Valid(data) {
		return nil, errors.New("not valid JSON")
	}
	// From here on the syntax is known to be correct, so the parser only has to split.
	d := &jsonDoc{src: string(data)}
	err := d.value(&d.root, nil, 0)
	d.src = ""
	return d, err
}

// skip passes white space and the separators, which are known to be in place.
func (d *jsonDoc) skip() byte {
	for d.pos < len(d.src) {
		switch c := d.src[d.pos]; c {
		case ' ', '\t', '\r', '\n', ',', ':':
			d.pos++
		default:
			return c
		}
	}
	return 0
}

func (d *jsonDoc) value(n *node, at *loc, depth int) error {
	d.nodes++
	if d.nodes > maxJSONNodes || depth > maxJSONDepth {
		return errTooLarge
	}
	switch c := d.skip(); c {
	case '{', '[':
		d.pos++
		return d.container(n, c == '{', at, depth)
	case '"':
		n.kind, n.text = kString, d.string()
	default:
		start := d.pos
		for d.pos < len(d.src) && strings.IndexByte(" \t\r\n,]}", d.src[d.pos]) < 0 {
			d.pos++
		}
		n.kind, n.text = kNumber, d.src[start:d.pos]
		switch c {
		case 'n':
			n.kind = kNull
		case 't', 'f':
			n.kind = kBool
		}
	}
	return nil
}

func (d *jsonDoc) container(n *node, object bool, at *loc, depth int) error {
	n.kind = kArray
	var seen map[string]struct{}
	if object {
		n.kind, seen = kObject, map[string]struct{}{}
	}
	here := loc{up: at, isKey: object}
	for {
		if c := d.skip(); c == '}' || c == ']' || c == 0 {
			d.pos++
			return nil
		}
		var m member
		here.index = len(n.kids)
		if object {
			m.key = d.string()
			here.key = m.key
			if _, dup := seen[m.key]; dup && len(d.dups) < maxFindings {
				d.dups = append(d.dups, here.name(""))
			}
			seen[m.key] = struct{}{}
		}
		if err := d.value(&m.val, &here, depth+1); err != nil {
			return err
		}
		n.kids = append(n.kids, m)
	}
}

// string reads the string that starts at the current position.
func (d *jsonDoc) string() string {
	start := d.pos
	escaped := false
	for d.pos++; d.pos < len(d.src) && d.src[d.pos] != '"'; d.pos++ {
		if d.src[d.pos] == '\\' {
			escaped = true
			d.pos++
		}
	}
	d.pos++
	raw := d.src[start:min(d.pos, len(d.src))]
	if !escaped && utf8.ValidString(raw) {
		return raw[1 : len(raw)-1]
	}
	var s string
	// The text is valid JSON, so this cannot fail.
	_ = json.Unmarshal([]byte(raw), &s)
	return s
}

// canonical returns a text that is equal for equal JSON values and only for those.
func (n *node) canonical() string {
	var b strings.Builder
	n.writeCanonical(&b)
	return b.String()
}

func (n *node) writeCanonical(b *strings.Builder) {
	str := func(tag byte, s string) {
		b.WriteByte(tag)
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
	}
	switch n.kind {
	case kNull, kBool:
		b.WriteString(n.text)
	case kNumber:
		d, _ := parseDecimal(n.text)
		b.WriteString(d.key())
	case kString, kText, kFile:
		str('s', n.text)
	case kArray:
		b.WriteByte('[')
		for i := range n.kids {
			n.kids[i].val.writeCanonical(b)
			b.WriteByte(',')
		}
		b.WriteByte(']')
	case kObject:
		order := make([]int, len(n.kids))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(i, j int) bool { return n.kids[order[i]].key < n.kids[order[j]].key })
		b.WriteByte('{')
		for _, i := range order {
			str('k', n.kids[i].key)
			n.kids[i].val.writeCanonical(b)
			b.WriteByte(',')
		}
		b.WriteByte('}')
	}
}
