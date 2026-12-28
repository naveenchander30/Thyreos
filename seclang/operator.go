package seclang

import (
	"fmt"
	"strings"
)

// parseOperator parses "[!][@name] argument"; without a name the text is a pattern for rx.
func parseOperator(s string) (Operator, error) {
	var op Operator
	s, op.Negate = strings.CutPrefix(s, "!")
	s = strings.TrimLeft(s, blanks)
	if !strings.HasPrefix(s, "@") {
		op.Name, op.Arg = "rx", s
		return op, nil
	}
	name, arg := s[1:], ""
	if i := strings.IndexAny(name, blanks); i >= 0 {
		name, arg = name[:i], strings.TrimLeft(name[i:], blanks)
	}
	if !isName(name) {
		return op, fmt.Errorf("invalid operator name %s", clip(name))
	}
	op.Name = strings.ToLower(name)
	switch op.Name {
	case "rx", "within", "contains", "containsword", "strmatch", "streq", "beginswith", "endswith":
		// These compare text, so a trailing blank is part of what they look for.
	default:
		arg = strings.TrimRight(arg, blanks)
	}
	op.Arg = arg
	return op, nil
}
