package learn

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// errUnsafe is returned for anything that must not be written into a rule. Paths and names
// come from clients, so only characters known to be harmless are let through; there is no
// escaping that ModSecurity 2, 3 and Coraza all agree on.
var errUnsafe = errors.New("learn: text not allowed in a rule")

// ruleSpec describes one rule to be rendered.
type ruleSpec struct {
	id       int
	method   string
	path     []segment
	except   [][]segment // more specific templates that path would match too
	variable string      // see selector
	operator string      // operator and argument
	trans    string      // transformations, for example "t:none"
	msg      string
}

// text renders the rule: a chain on method, path and value that adds the score of a critical
// match and lets the request continue.
func (r *ruleSpec) text() (string, error) {
	if methodIndex(r.method) < 0 {
		return "", errUnsafe
	}
	path, err := pathPattern(r.path)
	if err != nil {
		return "", err
	}
	msg := r.msg
	for i := 0; i < len(msg); i++ {
		if msg[i] < 0x20 || msg[i] > 0x7e || strings.IndexByte(`'"\%`, msg[i]) >= 0 {
			return "", errUnsafe
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `SecRule REQUEST_METHOD "@streq %s" \
    "id:%d,\
    phase:2,\
    pass,\
    t:none,\
    log,\
    msg:'%s',\
    tag:'thyreos/learned',\
    severity:'CRITICAL',\
    chain"
`, r.method, r.id, msg)
	fmt.Fprintf(&b, `    SecRule REQUEST_FILENAME "@rx \A%s\z" \
        "t:none,\
        chain"
`, path)
	if len(r.except) > 0 {
		alt := make([]string, len(r.except))
		for i, e := range r.except {
			if alt[i], err = pathPattern(e); err != nil {
				return "", err
			}
		}
		fmt.Fprintf(&b, `    SecRule REQUEST_FILENAME "!@rx \A(?:%s)\z" \
        "t:none,\
        chain"
`, strings.Join(alt, "|"))
	}
	fmt.Fprintf(&b, `    SecRule %s "%s" \
        "%s,\
        setvar:'tx.inbound_anomaly_score_pl1=+%%{tx.critical_anomaly_score}'"
`, r.variable, r.operator, r.trans)
	return b.String(), nil
}

// pathPattern returns an unanchored expression for a template. Rules anchor with \A and \z:
// Coraza and ModSecurity 3 compile patterns in multi-line mode, where ^ and $ also match at
// line breaks and "1\n<script>" would pass for a number.
func pathPattern(segs []segment) (string, error) {
	if len(segs) == 0 {
		return "/", nil
	}
	var b strings.Builder
	for _, s := range segs {
		b.WriteByte('/')
		switch {
		case s.isParam():
			b.WriteString("[^/]+")
		case safeLiteral(s.lit):
			b.WriteString(regexp.QuoteMeta(s.lit))
		default:
			return "", errUnsafe
		}
	}
	b.WriteString("/?")
	return b.String(), nil
}

// selector returns the variable that selects a parameter in collection. Names of letters,
// digits and "_.-" are used as they are. A few other characters, and array indexes in JSON
// names, need a regular expression, written without backslashes because engines differ in how
// they unescape variables.
func selector(collection, name string, json bool) (string, error) {
	if name == "" || len(name) > maxNameLen {
		return "", errUnsafe
	}
	plain := true
	var re strings.Builder
	parts := []string{name}
	if json {
		parts = strings.Split(name, ".")
	}
	for i, part := range parts {
		if i > 0 {
			re.WriteString("[.]")
		}
		if json && part == anyIndex {
			plain = false
			re.WriteString("[0-9]+")
			continue
		}
		for j := 0; j < len(part); j++ {
			switch c := part[j]; {
			case isAlnum(c), c == '_', c == '-':
				re.WriteByte(c)
			case c == '.':
				re.WriteString("[.]")
			case strings.IndexByte("[]:$@", c) >= 0:
				plain = false
				re.WriteString("[" + string(c) + "]")
			default:
				return "", errUnsafe
			}
		}
	}
	if plain {
		return collection + ":" + name, nil
	}
	return collection + ":/^" + re.String() + "$/", nil
}

// valuePattern returns the operator that fires on every value outside the profile.
func (a *analysis) valuePattern() string {
	var p string
	if a.typ == Enum {
		p = "(?:" + strings.Join(a.enum, "|") + ")" // identifiers need no escaping
	} else {
		p = a.typ.pattern(a.limit)
	}
	if a.empty {
		p = "(?:" + p + ")?"
	}
	return `!@rx \A` + p + `\z`
}

func (a *analysis) classPattern() string {
	var set strings.Builder
	for _, c := range a.forbidden {
		set.WriteString(classes[c].set)
	}
	return "@rx [" + set.String() + "]"
}
