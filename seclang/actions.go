package seclang

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// action is one element of an action list. value has its quotes resolved.
type action struct{ name, value string }

// splitActions splits "id:1,msg:'a, b',deny". Names are lower-cased but not checked.
func splitActions(s string) ([]action, error) {
	var list []action
	for {
		s = strings.TrimLeft(s, blanks)
		end := strings.IndexAny(s, ":,")
		if end < 0 {
			end = len(s)
		}
		a := action{name: strings.ToLower(strings.TrimRight(s[:end], blanks))}
		if a.name == "" {
			return nil, errors.New("empty action (stray comma?)")
		}
		s = s[end:]
		if s != "" && s[0] == ':' {
			s = strings.TrimLeft(s[1:], blanks)
			if strings.HasPrefix(s, "'") {
				var ok bool
				if a.value, s, ok = cutQuoted(s); !ok {
					return nil, fmt.Errorf("action %s: quote is never closed", clip(a.name))
				}
				s = strings.TrimLeft(s, blanks)
				if s != "" && s[0] != ',' {
					return nil, fmt.Errorf("action %s: missing comma before %s", clip(a.name), clip(s))
				}
			} else {
				end = strings.IndexByte(s, ',')
				if end < 0 {
					end = len(s)
				}
				a.value, s = strings.TrimRight(s[:end], blanks), s[end:]
			}
			if a.value == "" {
				return nil, fmt.Errorf("action %s: %w", clip(a.name), errNoArgument)
			}
		}
		list = append(list, a)
		if s == "" {
			return list, nil
		}
		s = s[1:]
	}
}

// defaults is what a rule inherits from the SecDefaultAction of its phase.
type defaults struct {
	defined     bool
	disposition Disposition
	status      int
	log, audit  bool
	transforms  []string
}

var builtinDefaults = defaults{disposition: Pass, status: 403, log: true, audit: true}

// flow collects the actions that are merged with the defaults.
type flow struct {
	disposition *Disposition // nil without a disruptive action
	block       bool
	status      int // 0 when absent
	log         *bool
	auditlog    bool
	noauditlog  bool
	transforms  []string
	clear       bool // t:none was seen: nothing is inherited
}

// apply handles a if it belongs to a flow.
func (f *flow) apply(a action) (known bool, err error) {
	switch a.name {
	case "pass", "deny", "drop", "block", "log", "nolog", "auditlog", "noauditlog":
		if a.value != "" {
			return true, errors.New("takes no argument")
		}
	case "allow":
		// allow:phase and allow:request permit less than Allow does.
		if a.value != "" {
			return true, fmt.Errorf("argument %s is not supported", clip(a.value))
		}
	case "status", "t":
		if a.value == "" {
			return true, errNoArgument
		}
	}
	// Of several disruptive actions, and of log and nolog, the last one counts.
	disrupt := func(d Disposition) { f.disposition, f.block = &d, false }
	setLog := func(on bool) { f.log = &on }
	switch a.name {
	case "pass":
		disrupt(Pass)
	case "deny":
		disrupt(Deny)
	case "drop":
		disrupt(Drop)
	case "allow":
		disrupt(Allow)
	case "block":
		f.disposition, f.block = nil, true
	case "log":
		setLog(true)
	case "nolog":
		setLog(false)
	case "auditlog":
		f.auditlog = true
	case "noauditlog":
		f.noauditlog = true
	case "status":
		n, err := parseNumber(a.value)
		if err != nil || n < 200 || n > 599 {
			return true, fmt.Errorf("invalid status %s", clip(a.value))
		}
		f.status = n
	case "t":
		if !isName(a.value) {
			return true, fmt.Errorf("invalid transformation %s", clip(a.value))
		}
		if strings.EqualFold(a.value, "none") {
			f.transforms, f.clear = nil, true
		} else {
			f.transforms = append(f.transforms, strings.ToLower(a.value))
		}
	default:
		return false, nil
	}
	return true, nil
}

// merge returns d overridden by the actions in f.
func (f *flow) merge(d defaults) defaults {
	if f.disposition != nil {
		d.disposition = *f.disposition
	}
	if f.status != 0 {
		d.status = f.status
	}
	if f.log != nil {
		d.log = *f.log
	}
	switch {
	case f.noauditlog:
		d.audit = false
	case f.auditlog:
		d.audit = true
	case f.log != nil && !*f.log:
		d.audit = false
	}
	inherited := d.transforms
	if f.clear {
		inherited = nil
	}
	// A fresh slice: rules must not share the array of their defaults.
	d.transforms = append(append([]string(nil), inherited...), f.transforms...)
	return d
}

// parseDefaultAction parses the argument of SecDefaultAction. Actions that a rule cannot
// inherit here are errors.
func parseDefaultAction(s string) (phase int, d defaults, err error) {
	list, err := splitActions(s)
	if err != nil {
		return 0, d, err
	}
	var f flow
	for _, a := range list {
		if a.name == "phase" {
			if phase, err = parsePhase(a.value); err != nil {
				return 0, d, err
			}
			continue
		}
		known, err := f.apply(a)
		if err != nil {
			return 0, d, fmt.Errorf("action %q: %w", a.name, err)
		}
		if !known {
			return 0, d, fmt.Errorf("action %s is not supported here", clip(a.name))
		}
	}
	switch {
	case phase == 0:
		return 0, d, errors.New("a phase is required")
	case f.block:
		return 0, d, errors.New("block has no meaning here")
	case f.disposition == nil:
		return 0, d, errors.New("a disruptive action (pass, deny, drop, allow) is required")
	}
	d = f.merge(builtinDefaults)
	d.defined = true
	return phase, d, nil
}

// ruleActions is the outcome of a rule's action list that is not in Rule itself.
type ruleActions struct {
	flow
	phase int // 0 when absent
	chain bool
}

// parseRuleActions fills r from the action list s.
func parseRuleActions(r *Rule, s string) (ruleActions, error) {
	var ra ruleActions
	r.Severity = -1
	if s == "" {
		return ra, nil
	}
	list, err := splitActions(s)
	if err != nil {
		return ra, err
	}
	for _, a := range list {
		known, err := ra.flow.apply(a)
		if !known {
			err = ra.apply(r, a)
		}
		if err != nil {
			return ra, fmt.Errorf("action %s: %w", clip(a.name), err)
		}
	}
	return ra, nil
}

func (ra *ruleActions) apply(r *Rule, a action) (err error) {
	switch a.name {
	case "chain", "capture", "multimatch":
		if a.value != "" {
			return errors.New("takes no argument")
		}
	case "id", "phase", "msg", "logdata", "severity", "tag", "ver", "rev", "maturity", "accuracy",
		"skipafter", "setvar", "ctl", "initcol":
		if a.value == "" {
			return errNoArgument
		}
	case "append", "deprecatevar", "exec", "expirevar", "pause", "prepend", "proxy", "redirect",
		"sanitisearg", "sanitisematched", "sanitisematchedbytes", "sanitiserequestheader",
		"sanitiseresponseheader", "setenv", "setrsc", "setsid", "setuid", "skip", "xmlns":
		return errors.New("not supported")
	default:
		return errors.New("unknown action")
	}

	switch a.name {
	case "chain":
		ra.chain = true
	case "capture":
		r.Capture = true
	case "multimatch":
		r.MultiMatch = true
	case "id":
		if r.ID != 0 {
			return errors.New("given twice")
		}
		r.ID, err = parseID(a.value)
	case "phase":
		ra.phase, err = parsePhase(a.value)
	case "msg":
		r.Msg = a.value
	case "logdata":
		r.LogData = a.value
	case "severity":
		r.Severity, err = parseSeverity(a.value)
	case "tag":
		r.Tags = append(r.Tags, a.value)
	case "ver":
		r.Ver = a.value
	case "rev", "maturity", "accuracy":
		// Descriptive only, and the syntax tree has no place for them.
	case "skipafter":
		r.SkipAfter = a.value
	case "setvar":
		var v SetVar
		v, err = parseSetVar(a.value)
		r.SetVars = append(r.SetVars, v)
	case "ctl":
		var c Ctl
		c, err = parseCtl(a.value)
		r.Ctls = append(r.Ctls, c)
	case "initcol":
		if name, key, ok := strings.Cut(a.value, "="); !ok || key == "" || !isName(name) {
			return fmt.Errorf("want collection=key, not %s", clip(a.value))
		}
		r.InitCols = append(r.InitCols, a.value)
	}
	return err
}

// parseNumber accepts digits only, unlike strconv.Atoi, which allows a sign.
func parseNumber(s string) (int, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, fmt.Errorf("invalid number %s", clip(s))
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("number out of range: %s", clip(s))
	}
	return n, nil
}

func parseID(s string) (int, error) {
	n, err := parseNumber(s)
	if err == nil && n == 0 {
		err = errors.New("a rule id must be positive")
	}
	return n, err
}

// checkIDRange accepts "10" and "10-20".
func checkIDRange(s string) error {
	from, to, isRange := strings.Cut(s, "-")
	lo, err := parseID(from)
	if err != nil || !isRange {
		return err
	}
	hi, err := parseID(to)
	if err == nil && hi < lo {
		err = fmt.Errorf("invalid id range %s", clip(s))
	}
	return err
}

func parsePhase(s string) (int, error) {
	switch strings.ToLower(s) {
	case "request":
		return 2, nil
	case "response":
		return 4, nil
	case "logging":
		return 5, nil
	}
	if len(s) == 1 && s[0] >= '1' && s[0] <= '5' {
		return int(s[0] - '0'), nil
	}
	return 0, fmt.Errorf("invalid phase %s", clip(s))
}

var severities = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func parseSeverity(s string) (int, error) {
	if len(s) == 1 && s[0] >= '0' && s[0] <= '7' {
		return int(s[0] - '0'), nil
	}
	for i, name := range severities {
		if strings.EqualFold(s, name) {
			return i, nil
		}
	}
	return -1, fmt.Errorf("invalid severity %s", clip(s))
}

// parseSetVar parses "[!]collection.key[=[+|-]value]".
func parseSetVar(s string) (SetVar, error) {
	v := SetVar{Value: "1"}
	s, unset := strings.CutPrefix(s, "!")
	name, value, hasValue := strings.Cut(s, "=")
	col, key, _ := strings.Cut(name, ".")
	key = strings.TrimSpace(key)
	if !isName(col) || key == "" {
		return v, fmt.Errorf("want collection.name=value, not %s", clip(s))
	}
	v.Collection, v.Key = strings.ToUpper(col), strings.ToLower(key)
	switch {
	case unset && hasValue:
		return v, errors.New("a variable that is unset takes no value")
	case unset:
		v.Op, v.Value = Unset, ""
	case hasValue && isRelative(value):
		v.Op, v.Value = Add, value[1:]
		if value[0] == '-' {
			v.Op = Subtract
		}
	case hasValue:
		v.Value = value
	}
	return v, nil
}

// isRelative reports whether a setvar value is a change: a sign, then a number or a macro.
// Anything else that starts with a sign, such as "-none-", is text to assign.
func isRelative(s string) bool {
	if s == "" || s[0] != '+' && s[0] != '-' {
		return false
	}
	number, _, macro := strings.Cut(s[1:], "%{")
	if number == "" {
		return macro || len(s) == 1
	}
	_, err := parseNumber(number)
	return err == nil
}
