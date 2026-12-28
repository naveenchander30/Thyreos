package operator

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"
)

const asciiSpaces = " \t\n\v\f\r"

// phraseMatch (@pm, @pmFromFile) matches a value that contains any phrase. The leftmost and
// then longest phrase is captured.
type phraseMatch struct {
	set     *LiteralSet
	phrases []string // lower case; nil if one is too short for a prefilter
}

func newPm(arg string, _ fs.FS) (Operator, error) {
	return newPhraseMatch(splitPhrases(arg)), nil
}

func newPmFromFile(arg string, files fs.FS) (Operator, error) {
	lines, err := readLines(arg, files)
	if err != nil {
		return nil, err
	}
	var phrases []string
	for _, line := range lines {
		line = strings.Trim(decodeHexPhrase(line), asciiSpaces)
		if line != "" && line[0] != '#' {
			phrases = append(phrases, line)
		}
	}
	return newPhraseMatch(phrases), nil
}

func newPhraseMatch(phrases []string) *phraseMatch {
	all := make([]string, 0, len(phrases))
	for _, p := range phrases {
		all = append(all, lowerASCII(p))
		// Matching ignores the case of ASCII letters only. A phrase with other letters is also
		// listed in lower case, as Coraza does.
		if !isASCII(p) && utf8.ValidString(p) {
			if lower := strings.ToLower(p); lower != lowerASCII(p) {
				all = append(all, lower)
			}
		}
	}
	o := &phraseMatch{set: NewLiteralSet(all), phrases: all}
	for _, p := range all {
		if len(p) < 2 {
			o.phrases = nil
		}
	}
	return o
}

func (o *phraseMatch) Match(in *Input) bool {
	if !in.Capture {
		return o.set.Contains(in.Value)
	}
	start, end, ok := o.set.Find(in.Value)
	if ok {
		in.capture(in.Value[start:end])
	}
	return ok
}

func (o *phraseMatch) Literals() ([]string, bool) {
	return o.phrases, len(o.phrases) > 0
}

func readLines(name string, files fs.FS) ([]string, error) {
	if files == nil {
		return nil, errors.New("no file system to read from")
	}
	data, err := fs.ReadFile(files, path.Clean(name))
	if err != nil {
		return nil, err
	}
	return strings.Split(string(data), "\n"), nil
}

// splitPhrases splits an @pm argument at white space. Text between two bars is hexadecimal,
// as in Snort: "a|20 0d|b" is one phrase. If any of it is malformed, bars are plain text.
func splitPhrases(s string) []string {
	parts, ok := decodeHexParts(s)
	if !ok {
		return strings.FieldsFunc(s, isASCIISpace)
	}
	var phrases []string
	var phrase strings.Builder
	flush := func() {
		if phrase.Len() > 0 {
			phrases = append(phrases, phrase.String())
			phrase.Reset()
		}
	}
	for i, part := range parts {
		if i%2 == 1 { // decoded; its white space does not separate
			phrase.WriteString(part)
			continue
		}
		for j := range len(part) {
			if isASCIISpace(rune(part[j])) {
				flush()
			} else {
				phrase.WriteByte(part[j])
			}
		}
	}
	flush()
	return phrases
}

func isASCIISpace(r rune) bool { return r == ' ' || r >= '\t' && r <= '\r' }

// decodeHexPhrase decodes |hex| in a text that is one phrase.
func decodeHexPhrase(s string) string {
	if parts, ok := decodeHexParts(s); ok {
		return strings.Join(parts, "")
	}
	return s
}

// decodeHexParts splits s at its bars and decodes every second part.
func decodeHexParts(s string) (parts []string, ok bool) {
	parts = strings.Split(s, "|")
	if len(parts)%2 == 0 {
		return nil, false
	}
	for i := 1; i < len(parts); i += 2 {
		var decoded []byte
		for field := range strings.SplitSeq(parts[i], " ") {
			b, err := hex.DecodeString(field)
			if err != nil {
				return nil, false
			}
			decoded = append(decoded, b...)
		}
		if len(decoded) == 0 {
			return nil, false
		}
		parts[i] = string(decoded)
	}
	return parts, true
}
