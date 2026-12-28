package transform

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"unsafe"
)

func lowercase(s string) string { return shiftCase(s, 'A') }
func uppercase(s string) string { return shiftCase(s, 'a') }

// shiftCase flips the case of the 26 ASCII letters that start at first.
func shiftCase(s string, first byte) string {
	i := 0
	for i < len(s) && s[i]-first >= 26 {
		i++
	}
	if i == len(s) {
		return s
	}
	out := []byte(s)
	for ; i < len(out); i++ {
		if out[i]-first < 26 {
			out[i] ^= 0x20
		}
	}
	return stringOf(out)
}

func length(s string) string {
	if s == "1" {
		return s
	}
	return strconv.Itoa(len(s))
}

// bytesOf returns the bytes of s without copying. They must not be changed.
func bytesOf(s string) []byte { return unsafe.Slice(unsafe.StringData(s), len(s)) }

// md5Sum and sha1Sum return the raw digest. Rules follow them with t:hexEncode.
func md5Sum(s string) string {
	d := md5.Sum(bytesOf(s))
	return string(d[:])
}

func sha1Sum(s string) string {
	d := sha1.Sum(bytesOf(s))
	return string(d[:])
}

func hexEncode(s string) string {
	if s == "" {
		return s
	}
	return hex.EncodeToString(bytesOf(s))
}

// hexDecode does not check its digits. Like ModSecurity it applies the digit arithmetic to
// any byte, and it ignores an odd last one.
func hexDecode(s string) string {
	if len(s) < 2 {
		return s[:0]
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		out[i] = looseHex(s[2*i])<<4 + looseHex(s[2*i+1])
	}
	return stringOf(out)
}

func looseHex(c byte) byte {
	if c >= 'A' {
		return c&0xdf - 'A' + 10
	}
	return c - '0'
}

func base64Encode(s string) string {
	if s == "" {
		return s
	}
	return base64.StdEncoding.EncodeToString(bytesOf(s))
}

func base64Decode(s string) string    { return decodeBase64(s, &base64Std) }
func base64DecodeExt(s string) string { return decodeBase64(s, &base64Ext) }

const notBase64 = 0xff

var base64Std, base64Ext = func() (std, ext [256]byte) {
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := range std {
		std[i] = notBase64
	}
	for i := range len(digits) {
		std[digits[i]] = byte(i)
	}
	ext = std
	ext['-'], ext['_'] = ext['+'], ext['/'] // the URL alphabet
	return std, ext
}()

// decodeBase64 skips every byte that is not a digit, padding included, as lenient decoders
// such as PHP's do. Stopping there would let one stray byte hide the rest.
func decodeBase64(s string, table *[256]byte) string {
	if s == "" {
		return s
	}
	out := make([]byte, 0, len(s)/4*3+3)
	acc, n := uint32(0), 0
	for i := range len(s) {
		d := table[s[i]]
		if d == notBase64 {
			continue
		}
		acc = acc<<6 | uint32(d)
		if n++; n == 4 {
			out = append(out, byte(acc>>16), byte(acc>>8), byte(acc))
			acc, n = 0, 0
		}
	}
	switch n {
	case 2:
		out = append(out, byte(acc>>4))
	case 3:
		out = append(out, byte(acc>>10), byte(acc>>2))
	}
	return stringOf(out)
}
