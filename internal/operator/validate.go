package operator

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"unicode/utf8"
)

// validateByteRange matches a value with a byte outside the allowed set.
type validateByteRange [256]bool

func newValidateByteRange(arg string, _ fs.FS) (Operator, error) {
	if arg == "" {
		return simple(func(*Input) bool { return true }), nil
	}
	var allowed validateByteRange
	for item := range strings.SplitSeq(arg, ",") {
		from, to, isRange := strings.Cut(strings.TrimSpace(item), "-")
		if !isRange {
			to = from
		}
		first, err := parseByte(from)
		if err != nil {
			return nil, err
		}
		last, err := parseByte(to)
		if err != nil {
			return nil, err
		}
		for b := first; b <= last; b++ {
			allowed[b] = true
		}
	}
	return &allowed, nil
}

func parseByte(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("invalid byte %q", s)
	}
	return n, nil
}

func (o *validateByteRange) Match(in *Input) bool {
	for i := range len(in.Value) {
		if !o[in.Value[i]] {
			return true
		}
	}
	return false
}

func validUTF8(s string) bool { return utf8.ValidString(s) }

// validURLEncoding reports whether two hexadecimal digits follow every '%'.
func validURLEncoding(s string) bool {
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			return true
		}
		if s = s[i+1:]; len(s) < 2 || !isHex(s[0]) || !isHex(s[1]) {
			return false
		}
		s = s[2:]
	}
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
}
