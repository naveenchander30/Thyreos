package operator

import (
	"cmp"
	"io/fs"
	"strings"
)

// numeric compares two integers of any size.
type numeric struct {
	test  func(order int) bool // order of the value relative to the argument
	arg   integer
	macro bool
}

func newNumeric(test func(int) bool) builder {
	return func(arg string, _ fs.FS) (Operator, error) {
		if arg == "" {
			return nil, errNoArgument
		}
		return &numeric{test: test, arg: parseInteger(arg), macro: hasMacro(arg)}, nil
	}
}

func (o *numeric) Match(in *Input) bool {
	arg := o.arg
	if o.macro {
		arg = parseInteger(in.Arg)
	}
	return o.test(parseInteger(in.Value).compare(arg))
}

// integer is a number in decimal digits without leading zeros. Zero has no digits.
type integer struct {
	negative bool
	digits   string
}

// parseInteger reads a number like atoi in C: after blanks and a sign, up to the first
// character that is not a digit. Text without a number is 0.
func parseInteger(s string) integer {
	s = strings.TrimLeft(s, asciiSpaces)
	var n integer
	if s != "" && (s[0] == '-' || s[0] == '+') {
		n.negative = s[0] == '-'
		s = s[1:]
	}
	s = strings.TrimLeft(s, "0")
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	n.digits = s[:end]
	if end == 0 {
		n.negative = false
	}
	return n
}

func (n integer) compare(m integer) int {
	if n.negative != m.negative {
		if n.negative {
			return -1
		}
		return 1
	}
	c := cmp.Compare(len(n.digits), len(m.digits))
	if c == 0 {
		c = strings.Compare(n.digits, m.digits)
	}
	if n.negative {
		return -c
	}
	return c
}
