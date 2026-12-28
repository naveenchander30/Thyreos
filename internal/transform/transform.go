// Package transform implements the ModSecurity transformation functions (t:lowercase, ...).
package transform

// Func transforms a value. It returns its argument itself when nothing changes, so that the
// caller can compare cheaply and no memory is allocated. It must accept any byte sequence.
type Func func(string) string

// Lookup is implemented in this package:
//
//	Lookup(name string) (Func, bool)   // name is matched case-insensitively
