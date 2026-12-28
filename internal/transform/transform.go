// Package transform implements the ModSecurity transformation functions (t:lowercase, ...).
//
// Results are byte-exact with OWASP Coraza v3.9.0, because the Core Rule Set is tested
// against it. Every function runs in time linear in its input.
package transform

import "strings"

// Func transforms a value. It returns its argument itself when nothing changes, so that the
// caller can compare cheaply and no memory is allocated. It must accept any byte sequence.
type Func func(string) string

// Lookup returns the transformation with the given name, which is matched case-insensitively.
// "none" is not a transformation: it clears a rule's list and is the parser's business.
func Lookup(name string) (Func, bool) {
	f, ok := funcs[strings.ToLower(name)]
	return f, ok
}

var funcs = map[string]Func{
	"base64decode":       base64Decode,
	"base64decodeext":    base64DecodeExt,
	"base64encode":       base64Encode,
	"cmdline":            cmdLine,
	"compresswhitespace": compressWhitespace,
	"cssdecode":          cssDecode,
	"escapeseqdecode":    escapeSeqDecode,
	"hexdecode":          hexDecode,
	"hexencode":          hexEncode,
	"htmlentitydecode":   htmlEntityDecode,
	"jsdecode":           jsDecode,
	"length":             length,
	"lowercase":          lowercase,
	"md5":                md5Sum,
	"normalisepath":      normalizePath,
	"normalisepathwin":   normalizePathWin,
	"normalizepath":      normalizePath,
	"normalizepathwin":   normalizePathWin,
	"removecomments":     removeComments,
	"removecommentschar": removeCommentsChar,
	"removenulls":        removeNulls,
	"removewhitespace":   removeWhitespace,
	"replacecomments":    replaceComments,
	"replacenulls":       replaceNulls,
	"sha1":               sha1Sum,
	"trim":               trim,
	"trimleft":           trimLeft,
	"trimright":          trimRight,
	"uppercase":          uppercase,
	"urldecode":          urlDecode,
	"urldecodeuni":       urlDecodeUni,
	"urlencode":          urlEncode,
	"utf8tounicode":      utf8ToUnicode,
}
