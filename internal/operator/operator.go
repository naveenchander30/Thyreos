// Package operator implements the ModSecurity rule operators (@rx, @pm, @detectSQLi, ...).
package operator

// Input is one evaluation of an operator.
type Input struct {
	Value string // the transformed field value
	Arg   string // the operator's argument with %{macros} already expanded
	// Capture asks for TX.0 to TX.9. Operators that support capturing fill Captures on a
	// match and set NCaptures; others ignore it.
	Capture   bool
	Captures  [10]string
	NCaptures int
}

// Operator tests a value. Negation (!@rx) is the caller's business. Implementations are
// immutable after New and safe for concurrent use.
type Operator interface {
	Match(*Input) bool
}

// Prefilterable is implemented by operators that can only match a value which contains, after
// ASCII lower-casing, at least one of a set of literals (themselves lower case, 2 bytes or
// more). ok is false when no such set can be proven. A wrong set hides attacks, so an
// operator that is unsure must return false.
type Prefilterable interface {
	Literals() (anyOf []string, ok bool)
}

// New is implemented in this package:
//
//	New(name, arg string, files fs.FS) (Operator, error)
//
// name has no '@' or '!' and is matched case-insensitively. files resolves @pmFromFile.
// arg may contain %{macros}: operators that support them must then use Input.Arg.
