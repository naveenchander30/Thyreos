package fields

import "strings"

// parseQuery splits "a=1&b=2" into fields, in order. Only '&' separates. It stops after limit
// pairs and reports whether more followed. Pairs without any text are skipped; a name without
// '=' has an empty value.
func parseQuery(s string, origin Origin, limit int) (out []Field, truncated bool) {
	if s == "" {
		return nil, false
	}
	out = make([]Field, 0, min(strings.Count(s, "&")+1, limit))
	for s != "" {
		var pair string
		pair, s, _ = strings.Cut(s, "&")
		if pair == "" {
			continue
		}
		if len(out) >= limit {
			return out, true
		}
		name, value, _ := strings.Cut(pair, "=")
		out = append(out, Field{formDecode(name), formDecode(value), origin})
	}
	return out, false
}

// percentDecode decodes each valid %XX once and leaves everything else, '+' included.
func percentDecode(s string) string {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		return unescape(s, i, false)
	}
	return s
}

// formDecode is percentDecode for form data, where '+' is a space.
func formDecode(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' || s[i] == '+' {
			return unescape(s, i, true)
		}
	}
	return s
}

// unescape decodes s, whose first i bytes hold nothing to decode.
func unescape(s string, i int, plus bool) string {
	var b strings.Builder
	b.Grow(len(s))
	start := i
	b.WriteString(s[:i])
	for i < len(s) {
		switch c := s[i]; {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteString(s[start:i])
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 3
			start = i
		case c == '+' && plus:
			b.WriteString(s[start:i])
			b.WriteByte(' ')
			i++
			start = i
		default:
			i++
		}
	}
	b.WriteString(s[start:])
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'f'
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c | 0x20 - 'a' + 10
}

var phpReplacer = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// PHPName returns the name under which PHP stores a parameter: "a.b" becomes "a_b". It is
// empty if PHP drops the parameter. For query, form and multipart fields (not JSON), Coraza lets
// ARGS:a_b, ARGS_NAMES and FILES:a_b see such aliases, without counting them or listing them in
// ARGS. Parsed does not hold aliases; a caller that selects by name can compare this too.
func PHPName(name string) string {
	name, _, _ = strings.Cut(name, "\x00")
	name = strings.TrimLeft(name, " ")
	base, index := name, ""
	if i := strings.IndexByte(name, '['); i == 0 {
		return ""
	} else if i > 0 && strings.IndexByte(name[i:], ']') >= 0 {
		base, index = name[:i], name[i:]
	}
	if !strings.ContainsAny(base, " .[") {
		return name
	}
	return phpReplacer.Replace(base) + index
}
