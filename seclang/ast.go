// Package seclang parses the ModSecurity rule language, as far as the OWASP Core Rule Set
// and coraza.conf-recommended use it, into a syntax tree. It does not evaluate anything.
package seclang

// File is a parsed rule set: every included file, flattened, in order.
type File struct{ Items []Item }

// Item is a *Rule, *Marker, *UpdateTarget or *Directive.
type Item interface{ Position() Pos }

// Pos is where an item starts.
type Pos struct {
	File string
	Line int
}

func (p Pos) Position() Pos { return p }

// Rule is a SecRule or, if Unconditional, a SecAction. SecDefaultAction has been applied:
// Phase, Disposition, Log and AuditLog are final (block has become the default's disruptive
// action), and Transforms has t:none resolved.
type Rule struct {
	Pos
	ID            int
	Phase         int // 1 to 5; links of a chain carry the phase of the first rule
	Unconditional bool
	Variables     []Variable
	Operator      Operator
	Transforms    []string // lower case, in order, without "none"
	MultiMatch    bool
	Capture       bool

	Msg, LogData string // may contain %{macros}
	Severity     int    // 0 (emergency) to 7 (debug), -1 when absent
	Tags         []string
	Ver          string
	Log          bool
	AuditLog     bool

	Disposition Disposition
	Status      int    // for Deny; default 403
	SkipAfter   string // marker name
	SetVars     []SetVar
	Ctls        []Ctl
	InitCols    []string // raw initcol arguments
	Chain       *Rule    // the next link
}

// Disposition is what a matching rule does to the transaction.
type Disposition uint8

const (
	Pass Disposition = iota
	Deny
	Drop
	Allow
)

// Variable is one target of a rule.
type Variable struct {
	Collection string // upper case, e.g. "ARGS", "REQUEST_HEADERS", "TX", "XML"
	Count      bool   // &ARGS
	Exclude    bool   // !ARGS:name
	Selector   string // text after ':', lower case unless Regex or XML; "" means all
	Regex      bool   // the selector was /.../; Selector holds the expression without slashes
}

// Operator is the test of a SecRule. An argument without @ is an "rx".
type Operator struct {
	Name   string // lower case, without '@'
	Negate bool
	Arg    string
}

// SetVar is one setvar action.
type SetVar struct {
	Collection string // upper case, normally "TX"
	Key        string // lower case; may contain %{macros}
	Op         SetVarOp
	Value      string // may contain %{macros}
}

type SetVarOp uint8

const (
	Assign   SetVarOp = iota // =x, or a bare name, which assigns "1"
	Add                      // =+x
	Subtract                 // =-x
	Unset                    // !tx.name
)

// Ctl is one ctl action, e.g. {Name: "ruleRemoveTargetById", Value: "942100", Target: "ARGS:q"}.
type Ctl struct{ Name, Value, Target string }

// Marker is a SecMarker.
type Marker struct {
	Pos
	Name string
}

// UpdateTarget is a SecRuleUpdateTargetById/ByTag/ByMsg.
type UpdateTarget struct {
	Pos
	By        string // "id", "tag" or "msg"
	Match     string // an id, an id range "1-9", or text
	Variables []Variable
}

// Directive is anything else the parser recognises (SecRuleEngine, SecRequestBodyLimit,
// SecRuleRemoveById, ...), left for the engine to interpret.
type Directive struct {
	Pos
	Name string // canonical spelling
	Args []string
}

// Parse is implemented in this package:
//
//	Parse(fsys fs.FS, name string, text string) (*File, error)
//
// name is used in positions. Include directives (globs allowed) are read from fsys.
// Errors carry the position. An unknown directive or action is an error, never ignored.
