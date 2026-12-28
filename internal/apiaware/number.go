package apiaware

import (
	"math/big"
	"math/bits"
	"strconv"
	"strings"
)

// scanNumber returns the end of the number starting at i, or i if there is none. JSON and
// GraphQL share this grammar.
func scanNumber(s string, i int) int {
	start := i
	if i < len(s) && s[i] == '-' {
		i++
	}
	switch {
	case i < len(s) && s[i] == '0':
		i++
	case i < len(s) && isDigit(s[i]):
		i = skipDigits(s, i)
	default:
		return start
	}
	if i < len(s) && s[i] == '.' {
		end := skipDigits(s, i+1)
		if end == i+1 {
			return start
		}
		i = end
	}
	if i < len(s) && s[i]|0x20 == 'e' {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		end := skipDigits(s, j)
		if end == j {
			return start
		}
		i = end
	}
	return i
}

func skipDigits(s string, i int) int {
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return i
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// decimal is digits × 10^exp exactly. digits has no leading or trailing zeros and is empty
// for zero, so equal numbers have equal representations. Unlike big.Rat it costs no more
// memory than the text, whatever the exponent.
type decimal struct {
	neg    bool
	digits string
	exp    int64
	source string // as written; for messages
}

// parseDecimal reads a JSON number.
func parseDecimal(s string) (decimal, bool) {
	if s == "" || scanNumber(s, 0) != len(s) {
		return decimal{}, false
	}
	d := decimal{source: s}
	if s[0] == '-' {
		d.neg, s = true, s[1:]
	}
	if e := strings.IndexAny(s, "eE"); e >= 0 {
		// Beyond this range every comparison comes out the same.
		const limit = 1 << 48
		n, err := strconv.ParseInt(strings.TrimPrefix(s[e+1:], "+"), 10, 64)
		if err != nil && s[e+1] == '-' {
			n = -limit
		} else if err != nil {
			n = limit
		}
		d.exp = min(max(n, -limit), limit)
		s = s[:e]
	}
	whole, frac, _ := strings.Cut(s, ".")
	d.exp -= int64(len(frac))
	digits := strings.TrimLeft(whole+frac, "0")
	d.digits = strings.TrimRight(digits, "0")
	d.exp += int64(len(digits) - len(d.digits))
	if d.digits == "" {
		return decimal{source: d.source}, true
	}
	return d, true
}

func (d decimal) isInteger() bool { return d.exp >= 0 }

func (d decimal) key() string {
	sign := "+"
	if d.neg {
		sign = "-"
	}
	return sign + d.digits + "e" + strconv.FormatInt(d.exp, 10)
}

func (d decimal) cmp(o decimal) int {
	switch {
	case d.digits == "" && o.digits == "":
		return 0
	case d.digits == "":
		return sign(!o.neg, -1)
	case o.digits == "":
		return sign(!d.neg, 1)
	case d.neg != o.neg:
		return sign(!d.neg, 1)
	}
	c := 0
	if a, b := int64(len(d.digits))+d.exp, int64(len(o.digits))+o.exp; a != b {
		c = sign(a > b, 1)
	} else {
		c = strings.Compare(d.digits, o.digits)
	}
	if d.neg {
		return -c
	}
	return c
}

// sign returns v if positive holds and -v otherwise.
func sign(positive bool, v int) int {
	if positive {
		return v
	}
	return -v
}

// multipleOf reports whether d is an integer multiple of m, which must not be zero.
func (d decimal) multipleOf(m decimal) bool {
	if d.digits == "" {
		return true
	}
	if d.exp < m.exp {
		// d would need a trailing zero digit, and it has none.
		return false
	}
	if len(m.digits) <= 18 {
		mod, _ := strconv.ParseUint(m.digits, 10, 64)
		return d.divisible(mod, uint64(d.exp-m.exp))
	}
	mod, _ := new(big.Int).SetString(m.digits, 10)
	rest, part, base := new(big.Int), new(big.Int), big.NewInt(0)
	for s := d.digits; s != ""; {
		n := min(18, len(s))
		chunk, _ := strconv.ParseInt(s[:n], 10, 64)
		pow := int64(1)
		for range n {
			pow *= 10
		}
		rest.Mul(rest, base.SetInt64(pow))
		rest.Add(rest, part.SetInt64(chunk))
		rest.Mod(rest, mod)
		s = s[n:]
	}
	shift := new(big.Int).Exp(big.NewInt(10), big.NewInt(d.exp-m.exp), mod)
	return rest.Mul(rest, shift).Mod(rest, mod).Sign() == 0
}

// divisible reports whether digits × 10^shift is a multiple of mod, which is not zero.
func (d decimal) divisible(mod, shift uint64) bool {
	mul := func(a, b uint64) uint64 {
		hi, lo := bits.Mul64(a, b)
		return bits.Rem64(hi, lo, mod)
	}
	rest := uint64(0)
	for i := range len(d.digits) {
		// mod has at most 18 digits, so this does not overflow.
		rest = (rest*10 + uint64(d.digits[i]-'0')) % mod
	}
	for pow := 10 % mod; shift > 0 && rest != 0; shift >>= 1 {
		if shift&1 != 0 {
			rest = mul(rest, pow)
		}
		pow = mul(pow, pow)
	}
	return rest == 0
}
