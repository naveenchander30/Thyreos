package seclang

import (
	"errors"
	"fmt"
	"strings"
)

type ctlSpec struct {
	name   string // canonical spelling
	check  func(value string) error
	target bool // the value is followed by ;TARGET
}

func anyValue(string) error { return nil }

func number(v string) error {
	_, err := parseNumber(v)
	return err
}

func oneOf(words ...string) func(string) error {
	return func(v string) error {
		for _, w := range words {
			if strings.EqualFold(v, w) {
				return nil
			}
		}
		return fmt.Errorf("value must be one of %s, not %s", strings.Join(words, ", "), clip(v))
	}
}

var ctls = func() map[string]ctlSpec {
	onOff := oneOf("On", "Off")
	m := map[string]ctlSpec{}
	for _, c := range []ctlSpec{
		{"auditEngine", oneOf("On", "Off", "RelevantOnly"), false},
		{"auditLogParts", anyValue, false},
		{"debugLogLevel", number, false},
		{"forceRequestBodyVariable", onOff, false},
		{"forceResponseBodyVariable", onOff, false},
		{"requestBodyAccess", onOff, false},
		{"requestBodyLimit", number, false},
		{"requestBodyProcessor", anyValue, false},
		{"responseBodyAccess", onOff, false},
		{"responseBodyLimit", number, false},
		{"responseBodyProcessor", anyValue, false},
		{"ruleEngine", oneOf("On", "Off", "DetectionOnly"), false},
		{"ruleRemoveById", checkIDRange, false},
		{"ruleRemoveByMsg", anyValue, false},
		{"ruleRemoveByTag", anyValue, false},
		{"ruleRemoveTargetById", checkIDRange, true},
		{"ruleRemoveTargetByMsg", anyValue, true},
		{"ruleRemoveTargetByTag", anyValue, true},
	} {
		m[strings.ToLower(c.name)] = c
	}
	return m
}()

// parseCtl parses "name=value" or "name=value;TARGET".
func parseCtl(s string) (Ctl, error) {
	name, value, _ := strings.Cut(s, "=")
	spec, ok := ctls[strings.ToLower(strings.Trim(name, blanks))]
	if !ok {
		return Ctl{}, fmt.Errorf("unknown option %s", clip(name))
	}
	c := Ctl{Name: spec.name}
	if spec.target {
		value, c.Target, _ = strings.Cut(value, ";")
		c.Target = strings.Trim(c.Target, blanks)
		vars, err := ParseVariables(c.Target)
		if err != nil {
			return c, fmt.Errorf("%s: %w", spec.name, err)
		}
		if len(vars) != 1 || vars[0].Count || vars[0].Exclude {
			return c, fmt.Errorf("%s: want one plain target, not %s", spec.name, clip(c.Target))
		}
	}
	c.Value = strings.Trim(value, blanks)
	err := spec.check(c.Value)
	if c.Value == "" {
		err = errors.New("value missing")
	}
	if err != nil {
		return c, fmt.Errorf("%s: %w", spec.name, err)
	}
	return c, nil
}
