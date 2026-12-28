package apiaware

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// typeSet is a set of JSON types. A number without a fractional part is an integer.
type typeSet uint8

const (
	isNull typeSet = 1 << iota
	isBool
	isInteger
	isFraction // a number that is not an integer
	isString
	isArray
	isObject

	isNumber  = isInteger | isFraction
	isScalar  = isNull | isBool | isNumber | isString
	isAnyType = isScalar | isArray | isObject
)

var typeNames = map[string]typeSet{
	"null": isNull, "boolean": isBool, "integer": isInteger, "number": isNumber,
	"string": isString, "array": isArray, "object": isObject,
}

// schema is a compiled schema object. Zero values mean that a keyword is absent, except
// for the lengths, where that is -1.
type schema struct {
	never    bool     // the schema "false"
	types    typeSet  // 0: any
	typeText string   // for messages
	mask     typeSet  // what types, $ref and the combinators together allow
	nullable bool     // OpenAPI 3.0
	readOnly bool     // the property is only sent in responses
	enum     []string // canonical values
	enumText string
	hasEnum  bool

	min, max           *decimal
	minOpen, maxOpen   *decimal // exclusive bounds
	multipleOf         *decimal
	minLen, maxLen     int
	pattern            *regexp.Regexp
	format             string
	prefix             []*schema
	items              *schema
	minItems, maxItems int
	unique             bool
	props              map[string]*schema
	patternProps       []patternSchema
	additional         *schema
	required           []string
	minProps, maxProps int

	ref                 *schema
	allOf, anyOf, oneOf []*schema
	not                 *schema
}

func newSchema() *schema {
	return &schema{minLen: -1, maxLen: -1, minItems: -1, maxItems: -1, minProps: -1, maxProps: -1}
}

type patternSchema struct {
	re *regexp.Regexp
	s  *schema
}

// inPlace calls f for every schema that applies to the same value as s.
func (s *schema) inPlace(f func(*schema)) {
	if s.ref != nil {
		f(s.ref)
	}
	for _, list := range [][]*schema{s.allOf, s.anyOf, s.oneOf} {
		for _, sub := range list {
			f(sub)
		}
	}
	if s.not != nil {
		f(s.not)
	}
}

// compiler turns parts of an OpenAPI document into their checked form.
type compiler struct {
	doc      *node
	v31      bool
	schemas  map[string]*schema // by JSON pointer
	order    []*schema
	warnings []string
	warned   map[string]bool
}

func (c *compiler) warn(ptr, format string, args ...any) {
	w := ptr + ": " + fmt.Sprintf(format, args...)
	if !c.warned[w] {
		c.warned[w] = true
		c.warnings = append(c.warnings, w)
	}
}

func child(ptr, key string) string {
	return ptr + "/" + strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// target resolves the text of a $ref.
func (c *compiler) target(ref *node, from string) (*node, string, error) {
	if ref.kind != kString {
		return nil, "", fmt.Errorf("%s: $ref must be a string", from)
	}
	frag, local := strings.CutPrefix(ref.text, "#")
	if !local {
		return nil, "", fmt.Errorf("%s: $ref %s leaves the document, which is not supported", from, clip(ref.text))
	}
	frag, err := unescapePercent(frag, false)
	if err != nil || frag != "" && frag[0] != '/' {
		return nil, "", fmt.Errorf("%s: $ref %s is not a JSON pointer", from, clip(ref.text))
	}
	n, ptr := c.doc, "#"
	if frag != "" {
		for _, key := range strings.Split(frag[1:], "/") {
			key = strings.ReplaceAll(strings.ReplaceAll(key, "~1", "/"), "~0", "~")
			var next *node
			if n.kind == kArray {
				if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(n.kids) {
					next = &n.kids[i].val
				}
			} else {
				next = n.get(key)
			}
			if next == nil {
				return nil, "", fmt.Errorf("%s: $ref %s points nowhere", from, clip(ref.text))
			}
			n, ptr = next, child(ptr, key)
		}
	}
	return n, ptr, nil
}

// resolve follows the references of anything but a schema.
func (c *compiler) resolve(n *node, ptr string) (*node, string, error) {
	for range 32 {
		ref := n.get("$ref")
		if ref == nil {
			return n, ptr, nil
		}
		var err error
		if n, ptr, err = c.target(ref, ptr); err != nil {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("%s: $ref does not end", ptr)
}

// schema compiles the schema at ptr. References are entered into c.schemas before they are
// followed, so recursive schemas become recursive structures.
func (c *compiler) schema(n *node, ptr string) (*schema, error) {
	if s := c.schemas[ptr]; s != nil {
		return s, nil
	}
	s := newSchema()
	c.schemas[ptr] = s
	c.order = append(c.order, s)
	switch n.kind {
	case kBool:
		s.never = n.text == "false"
		return s, nil
	case kObject:
	default:
		return nil, fmt.Errorf("%s: a schema must be an object", ptr)
	}
	if ref := n.get("$ref"); ref != nil {
		to, toPtr, err := c.target(ref, ptr)
		if err != nil {
			return nil, err
		}
		if s.ref, err = c.schema(to, toPtr); err != nil {
			return nil, err
		}
		if !c.v31 {
			for _, k := range n.kids {
				if k.key != "$ref" && !annotations[k.key] {
					c.warn(ptr, "%s next to $ref is ignored in OpenAPI 3.0", clip(k.key))
				}
			}
			return s, nil
		}
	}
	for i := range n.kids {
		if err := c.keyword(s, n.kids[i].key, &n.kids[i].val, ptr); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// annotations describe and do not constrain, or only hold other definitions.
var annotations = map[string]bool{
	"title": true, "description": true, "default": true, "example": true, "examples": true,
	"deprecated": true, "writeOnly": true, "externalDocs": true, "xml": true,
	"$comment": true, "$defs": true, "definitions": true, "summary": true,
}

func (c *compiler) keyword(s *schema, key string, v *node, ptr string) (err error) {
	at := child(ptr, key)
	switch key {
	case "$ref":
	case "type":
		err = c.types(s, v, at)
	case "nullable":
		if c.v31 {
			c.warn(ptr, `"nullable" does not exist in OpenAPI 3.1 and is ignored`)
			return nil
		}
		s.nullable, err = boolean(v, at)
	case "readOnly":
		s.readOnly, err = boolean(v, at)
	case "enum":
		if v.kind != kArray {
			return fmt.Errorf("%s: must be an array", at)
		}
		s.setEnum(v.kids)
	case "const":
		sub := newSchema()
		sub.setEnum([]member{{val: *v}})
		c.order = append(c.order, sub)
		s.allOf = append(s.allOf, sub)
	case "minimum":
		s.min, err = number(v, at)
	case "maximum":
		s.max, err = number(v, at)
	case "exclusiveMinimum":
		s.minOpen, err = c.exclusive(v, at)
	case "exclusiveMaximum":
		s.maxOpen, err = c.exclusive(v, at)
	case "multipleOf":
		if s.multipleOf, err = number(v, at); err == nil && (s.multipleOf.neg || s.multipleOf.digits == "") {
			err = fmt.Errorf("%s: must be greater than 0", at)
		}
	case "minLength":
		s.minLen, err = count(v, at)
	case "maxLength":
		s.maxLen, err = count(v, at)
	case "minItems":
		s.minItems, err = count(v, at)
	case "maxItems":
		s.maxItems, err = count(v, at)
	case "minProperties":
		s.minProps, err = count(v, at)
	case "maxProperties":
		s.maxProps, err = count(v, at)
	case "uniqueItems":
		s.unique, err = boolean(v, at)
	case "pattern":
		if v.kind != kString {
			return fmt.Errorf("%s: must be a string", at)
		}
		s.pattern = c.regexp(v.text, at)
	case "format":
		if v.kind != kString {
			return fmt.Errorf("%s: must be a string", at)
		}
		if formats[v.text] != nil {
			s.format = v.text
		} else {
			c.warn(ptr, "format %s is not checked", clip(v.text))
		}
	case "items":
		if v.kind == kArray {
			c.warn(ptr, `"items" with a list is not checked; use "prefixItems"`)
			return nil
		}
		s.items, err = c.schema(v, at)
	case "prefixItems":
		s.prefix, err = c.list(v, at)
	case "allOf":
		var list []*schema
		list, err = c.list(v, at)
		s.allOf = append(s.allOf, list...)
	case "anyOf":
		s.anyOf, err = c.list(v, at)
	case "oneOf":
		s.oneOf, err = c.list(v, at)
	case "not":
		s.not, err = c.schema(v, at)
	case "properties":
		if v.kind != kObject {
			return fmt.Errorf("%s: must be an object", at)
		}
		s.props = make(map[string]*schema, len(v.kids))
		for i := range v.kids {
			name := v.kids[i].key
			if s.props[name], err = c.schema(&v.kids[i].val, child(at, name)); err != nil {
				return err
			}
		}
	case "patternProperties":
		if v.kind != kObject {
			return fmt.Errorf("%s: must be an object", at)
		}
		for i := range v.kids {
			name := v.kids[i].key
			sub, err := c.schema(&v.kids[i].val, child(at, name))
			if err != nil {
				return err
			}
			// Without its pattern the entry takes every property, so that
			// additionalProperties does not refuse what the specification allows.
			re := c.regexp(name, child(at, name))
			if re == nil {
				sub = newSchema()
			}
			s.patternProps = append(s.patternProps, patternSchema{re, sub})
		}
	case "additionalProperties":
		s.additional, err = c.schema(v, at)
	case "required":
		if v.kind != kArray {
			return fmt.Errorf("%s: must be an array", at)
		}
		for i := range v.kids {
			if v.kids[i].val.kind != kString {
				return fmt.Errorf("%s: must contain strings", at)
			}
			s.required = append(s.required, v.kids[i].val.text)
		}
	default:
		if !annotations[key] && !strings.HasPrefix(key, "x-") {
			c.warn(ptr, "keyword %s is not checked", clip(key))
		}
	}
	return err
}

func (s *schema) setEnum(values []member) {
	const most = 8
	s.hasEnum = true
	var text []string
	for i := range values {
		v := &values[i].val
		s.enum = append(s.enum, v.canonical())
		switch {
		case i == most:
			text = append(text, "...")
		case i > most:
		case v.kind == kString:
			text = append(text, clip(v.text))
		case v.kind == kArray || v.kind == kObject:
			text = append(text, "a fixed "+kindName(v))
		default:
			text = append(text, cut(v.text, maxNameLen))
		}
	}
	s.enumText = strings.Join(text, ", ")
}

func (c *compiler) types(s *schema, v *node, at string) error {
	list := []member{{val: *v}}
	if v.kind == kArray {
		list = v.kids
	}
	var names []string
	for i := range list {
		t, ok := typeNames[list[i].val.text]
		if list[i].val.kind != kString || !ok {
			return fmt.Errorf("%s: %s is not a type", at, clip(list[i].val.text))
		}
		s.types |= t
		names = append(names, list[i].val.text)
	}
	if s.types == 0 {
		return fmt.Errorf("%s: no type given", at)
	}
	s.typeText = strings.Join(names, " or ")
	return nil
}

func (c *compiler) list(v *node, at string) ([]*schema, error) {
	if v.kind != kArray || len(v.kids) == 0 {
		return nil, fmt.Errorf("%s: must be a list of schemas", at)
	}
	out := make([]*schema, len(v.kids))
	for i := range v.kids {
		var err error
		if out[i], err = c.schema(&v.kids[i].val, child(at, strconv.Itoa(i))); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// exclusive reads an exclusive bound: a number in 3.1, in 3.0 a flag that changes the
// inclusive bound. The flag is marked by an empty decimal and settled in finish.
func (c *compiler) exclusive(v *node, at string) (*decimal, error) {
	if v.kind == kBool {
		if v.text == "true" {
			return flagged, nil
		}
		return nil, nil
	}
	return number(v, at)
}

var flagged = new(decimal)

// regexp compiles a pattern, or warns that it is not checked.
func (c *compiler) regexp(pattern, at string) *regexp.Regexp {
	re, err := regexp.Compile(fromECMA(pattern))
	if err != nil {
		c.warn(at, "pattern %s is not checked: RE2 cannot compile it", clip(pattern))
		return nil
	}
	return re
}

// fromECMA rewrites \uXXXX, the one common escape that RE2 spells differently.
func fromECMA(p string) string {
	if !strings.Contains(p, `\u`) {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] != '\\' || i+1 == len(p) {
			b.WriteByte(p[i])
			continue
		}
		if p[i+1] == 'u' && len(p) >= i+6 {
			if _, ok := hexRune(p[i+2 : i+6]); ok {
				b.WriteString(`\x{` + p[i+2:i+6] + `}`)
				i += 5
				continue
			}
		}
		b.WriteString(p[i : i+2])
		i++
	}
	return b.String()
}

func number(v *node, at string) (*decimal, error) {
	if v.kind == kNumber {
		if d, ok := parseDecimal(v.text); ok {
			return &d, nil
		}
	}
	return nil, fmt.Errorf("%s: must be a number", at)
}

func count(v *node, at string) (int, error) {
	if d, err := number(v, at); err == nil && !d.neg && d.isInteger() {
		if len(d.digits)+int(min(d.exp, 100)) > 18 {
			return 1 << 62, nil
		}
		n, _ := strconv.Atoi(d.digits + strings.Repeat("0", int(d.exp)))
		return n, nil
	}
	return 0, fmt.Errorf("%s: must be a non-negative integer", at)
}

func boolean(v *node, at string) (bool, error) {
	if v.kind != kBool {
		return false, fmt.Errorf("%s: must be true or false", at)
	}
	return v.text == "true", nil
}

// finish settles what needs all schemas: it refuses schemas that apply to a value because
// they apply to that value, and computes the types each allows.
func (c *compiler) finish() error {
	const visiting, done = 1, 2
	state := map[*schema]int{}
	var visit func(*schema) error
	visit = func(s *schema) error {
		switch state[s] {
		case done:
			return nil
		case visiting:
			for ptr, o := range c.schemas {
				if o == s {
					return fmt.Errorf("%s: the schema refers to itself without end", ptr)
				}
			}
			return fmt.Errorf("a schema refers to itself without end")
		}
		state[s] = visiting
		var err error
		s.inPlace(func(sub *schema) {
			if err == nil {
				err = visit(sub)
			}
		})
		if err != nil {
			return err
		}
		state[s] = done
		s.settle()
		return nil
	}
	for _, s := range c.order {
		if err := visit(s); err != nil {
			return err
		}
	}
	return nil
}

func (s *schema) settle() {
	if s.minOpen == flagged {
		s.minOpen, s.min = s.min, nil
	}
	if s.maxOpen == flagged {
		s.maxOpen, s.max = s.max, nil
	}
	s.mask = isAnyType
	if s.types != 0 {
		s.mask = s.types
	}
	if s.never {
		s.mask = 0
	}
	if s.ref != nil {
		s.mask &= s.ref.mask
		s.readOnly = s.readOnly || s.ref.readOnly
	}
	for _, sub := range s.allOf {
		s.mask &= sub.mask
	}
	for _, list := range [][]*schema{s.anyOf, s.oneOf} {
		if len(list) > 0 {
			var any typeSet
			for _, sub := range list {
				any |= sub.mask
			}
			s.mask &= any
		}
	}
	if s.nullable {
		s.mask |= isNull
	}
}
