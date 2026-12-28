package engine

import (
	"fmt"
	"strings"
)

// macro is a text with %{variable} references.
type macro struct {
	parts  []macroPart
	static bool // no references: text is the whole value
	text   string
}

type macroPart struct {
	text string
	slot int // TX variable, or -1
	kind kind
	ref  bool // a reference to kind (when slot is -1)
	name string
}

func (c *compiler) macro(s string) (macro, error) {
	if !strings.Contains(s, "%{") {
		return macro{static: true, text: s}, nil
	}
	var m macro
	for s != "" {
		i := strings.Index(s, "%{")
		if i < 0 {
			m.parts = append(m.parts, macroPart{text: s, slot: -1})
			break
		}
		if i > 0 {
			m.parts = append(m.parts, macroPart{text: s[:i], slot: -1})
		}
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			return macro{}, fmt.Errorf("unterminated macro in %q", s)
		}
		ref := s[i+2 : i+end]
		s = s[i+end+1:]
		name, key, _ := strings.Cut(ref, ".")
		name = strings.ToUpper(name)
		if name == "TX" {
			m.parts = append(m.parts, macroPart{slot: c.slots.of(key)})
			continue
		}
		spec, ok := variables[name]
		if !ok || len(spec.kinds) == 0 {
			return macro{}, fmt.Errorf("unknown variable in macro %%{%s}", ref)
		}
		m.parts = append(m.parts, macroPart{slot: -1, ref: true, kind: spec.kinds[0], name: strings.ToLower(key)})
		if len(spec.kinds) > 1 {
			// Only the first list holding the key counts; expand looks at them in order.
			m.parts[len(m.parts)-1].text = name
		}
	}
	return m, nil
}

func (tx *transaction) expand(m *macro) string {
	if m.static {
		return m.text
	}
	if len(m.parts) == 1 {
		return tx.expandPart(&m.parts[0])
	}
	var sb strings.Builder
	for i := range m.parts {
		sb.WriteString(tx.expandPart(&m.parts[i]))
	}
	return sb.String()
}

func (tx *transaction) expandPart(p *macroPart) string {
	switch {
	case p.slot >= 0:
		return tx.slots[p.slot].String()
	case !p.ref:
		return p.text
	case p.kind > lastStatic:
		return tx.dynamic(p.kind)
	}
	kinds := []kind{p.kind}
	if p.text != "" {
		kinds = variables[p.text].kinds
	}
	for _, k := range kinds {
		for _, it := range tx.items[k] {
			if p.name == "" || strings.EqualFold(it.name, p.name) {
				return tx.tab.strs[it.str]
			}
		}
	}
	return ""
}
