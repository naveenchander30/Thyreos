package transform

import "unsafe"

// rewriter builds a changed copy of src from replacements given in ascending order. Text
// between replacements is copied in bulk, and nothing is allocated until the first one.
type rewriter struct {
	src  string
	out  []byte
	done int // src[:done] is accounted for in out
}

func (r *rewriter) flush(start int) {
	if r.out == nil {
		r.out = make([]byte, 0, len(r.src))
	}
	r.out = append(r.out, r.src[r.done:start]...)
}

// drop removes src[start:end].
func (r *rewriter) drop(start, end int) {
	r.flush(start)
	r.done = end
}

// put replaces src[start:end] with b.
func (r *rewriter) put(start, end int, b byte) {
	r.flush(start)
	r.out = append(r.out, b)
	r.done = end
}

// putString replaces src[start:end] with s.
func (r *rewriter) putString(start, end int, s string) {
	r.flush(start)
	r.out = append(r.out, s...)
	r.done = end
}

// result returns the rewritten text, or src itself if nothing was replaced.
func (r *rewriter) result() string {
	if r.out == nil {
		return r.src
	}
	r.flush(len(r.src))
	r.done = len(r.src)
	return stringOf(r.out)
}

// stringOf returns b as a string without copying. b must not change afterwards.
func stringOf(b []byte) string { return unsafe.String(unsafe.SliceData(b), len(b)) }

const notHex = 0xff

// hexValue maps a hexadecimal digit to its value and any other byte to notHex.
var hexValue = func() (t [256]byte) {
	for i := range t {
		t[i] = notHex
	}
	for i := range byte(10) {
		t['0'+i] = i
	}
	for i := range byte(6) {
		t['a'+i], t['A'+i] = 10+i, 10+i
	}
	return t
}()

// hexPair decodes the two hexadecimal digits at s[i:].
func hexPair(s string, i int) (byte, bool) {
	if i+2 > len(s) {
		return 0, false
	}
	hi, lo := hexValue[s[i]], hexValue[s[i+1]]
	return hi<<4 | lo&0xf, hi != notHex && lo != notHex
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// octal decodes the octal digits at s[i:], at most limit of them, and returns their number.
func octal(s string, i, limit int) (value, n int) {
	for n < limit && i+n < len(s) && isOctal(s[i+n]) {
		value = value<<3 | int(s[i+n]-'0')
		n++
	}
	return value, n
}
