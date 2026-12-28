package engine

import (
	"errors"
	"strconv"
	"strings"
)

// slotNames numbers the TX variables whose names are known when the rules are compiled, so
// that reading one at run time is an array access. Slots 0 to 9 are the captures.
type slotNames struct {
	index map[string]int
	names []string
}

func newSlotNames() *slotNames {
	s := &slotNames{index: map[string]int{}}
	for i := 0; i < 10; i++ {
		s.of(strconv.Itoa(i))
	}
	return s
}

func (s *slotNames) of(name string) int {
	name = strings.ToLower(name)
	if i, ok := s.index[name]; ok {
		return i
	}
	i := len(s.names)
	s.index[name] = i
	s.names = append(s.names, name)
	return i
}

// txVar is a TX variable. Numbers are kept as numbers: most TX variables are counters and
// thresholds that are compared far more often than printed.
type txVar struct {
	set   bool
	isNum bool
	num   int
	str   string
}

func numVar(n int) txVar { return txVar{set: true, isNum: true, num: n} }

func strVar(s string) txVar {
	// Only the canonical spelling may be stored as a number, or "007" would change.
	if n, ok := canonicalInt(s); ok {
		return numVar(n)
	}
	return txVar{set: true, str: s}
}

func canonicalInt(s string) (int, bool) {
	if s == "" || len(s) > 18 || (s[0] != '-' && (s[0] < '0' || s[0] > '9')) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || (len(s) > 1 && s[0] == '0') || (s[0] == '-' && (n == 0 || s[1] == '0')) {
		return 0, false
	}
	return n, true
}

func (v *txVar) String() string {
	if v.isNum {
		return strconv.Itoa(v.num)
	}
	return v.str
}

func (v *txVar) Int() int {
	if v.isNum {
		return v.num
	}
	return toInt(v.str)
}

// toInt reads a number the way the numeric operators do: text is 0, and a number that does
// not fit is the largest that does.
func toInt(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	return n
}

// lookupTX returns a TX variable by a name computed at run time.
func (tx *transaction) lookupTX(name string) *txVar {
	if i, ok := tx.e.slots.index[name]; ok {
		return &tx.slots[i]
	}
	if v, ok := tx.extra[name]; ok {
		return v
	}
	return nil
}

// maxExtraTX bounds the variables whose names contain client data, such as the
// per-parameter counters of the HTTP parameter pollution rules.
const maxExtraTX = 4096

func (tx *transaction) storeTX(name string) *txVar {
	if v := tx.lookupTX(name); v != nil {
		return v
	}
	if len(tx.extra) >= maxExtraTX {
		return nil
	}
	if tx.extra == nil {
		tx.extra = map[string]*txVar{}
	}
	v := &txVar{}
	tx.extra[name] = v
	tx.extraNames = append(tx.extraNames, name)
	return v
}
