package apiaware

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// decodeSpec reads an OpenAPI document written in JSON or YAML.
func decodeSpec(data []byte) (*node, error) {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) > 0 && t[0] == '{' {
		// YAML contains JSON, but the YAML parser refuses tabs.
		if doc, err := decodeJSON(data); err == nil {
			if len(doc.dups) > 0 {
				return nil, fmt.Errorf("duplicate member %s", clip(doc.dups[0]))
			}
			return &doc.root, nil
		} else if errors.Is(err, errTooLarge) {
			return nil, err
		}
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil, errors.New("the document is empty")
	}
	c := yamlConverter{left: maxJSONNodes}
	n, err := c.convert(root.Content[0], 0)
	return &n, err
}

type yamlConverter struct{ left int }

func (c *yamlConverter) convert(y *yaml.Node, depth int) (node, error) {
	// The bounds also stop aliases that contain themselves or multiply.
	if c.left--; c.left < 0 || depth > maxJSONDepth {
		return node{}, errTooLarge
	}
	switch y.Kind {
	case yaml.AliasNode:
		return c.convert(y.Alias, depth+1)
	case yaml.SequenceNode:
		n := node{kind: kArray}
		for _, item := range y.Content {
			v, err := c.convert(item, depth+1)
			if err != nil {
				return n, err
			}
			n.kids = append(n.kids, member{val: v})
		}
		return n, nil
	case yaml.MappingNode:
		return c.mapping(y, depth)
	case yaml.ScalarNode:
		return scalar(y)
	}
	return node{}, fmt.Errorf("line %d: unexpected YAML", y.Line)
}

func (c *yamlConverter) mapping(y *yaml.Node, depth int) (node, error) {
	n := node{kind: kObject}
	seen := map[string]bool{}
	var merged []node
	for i := 0; i+1 < len(y.Content); i += 2 {
		key := y.Content[i]
		for key.Kind == yaml.AliasNode {
			key = key.Alias
		}
		if key.Kind != yaml.ScalarNode {
			return n, fmt.Errorf("line %d: a key must be a scalar", key.Line)
		}
		v, err := c.convert(y.Content[i+1], depth+1)
		if err != nil {
			return n, err
		}
		if key.ShortTag() == "!!merge" {
			if v.kind == kArray {
				for _, k := range v.kids {
					merged = append(merged, k.val)
				}
			} else {
				merged = append(merged, v)
			}
			continue
		}
		if seen[key.Value] {
			return n, fmt.Errorf("line %d: duplicate key %s", key.Line, clip(key.Value))
		}
		seen[key.Value] = true
		n.kids = append(n.kids, member{key.Value, v})
	}
	for _, m := range merged {
		if m.kind != kObject {
			return n, fmt.Errorf("line %d: a merge key needs a mapping", y.Line)
		}
		for _, k := range m.kids {
			if !seen[k.key] {
				seen[k.key] = true
				if c.left--; c.left < 0 {
					return n, errTooLarge
				}
				n.kids = append(n.kids, k)
			}
		}
	}
	return n, nil
}

func scalar(y *yaml.Node) (node, error) {
	bad := func() (node, error) {
		return node{}, fmt.Errorf("line %d: %s is not a value JSON can express", y.Line, clip(y.Value))
	}
	switch y.ShortTag() {
	case "!!null":
		return node{kind: kNull, text: "null"}, nil
	case "!!bool":
		return node{kind: kBool, text: strings.ToLower(y.Value)}, nil
	case "!!int", "!!float":
		if scanNumber(y.Value, 0) == len(y.Value) && y.Value != "" {
			return node{kind: kNumber, text: y.Value}, nil
		}
		text := strings.ReplaceAll(y.Value, "_", "")
		if i, err := strconv.ParseInt(text, 0, 64); err == nil {
			return node{kind: kNumber, text: strconv.FormatInt(i, 10)}, nil
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return bad()
		}
		return node{kind: kNumber, text: strconv.FormatFloat(f, 'g', -1, 64)}, nil
	}
	// Dates and binary data are strings in OpenAPI.
	return node{kind: kString, text: y.Value}, nil
}
