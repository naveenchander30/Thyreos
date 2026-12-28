package operator

import (
	"io/fs"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/wasilibs/go-re2"
	"github.com/wasilibs/go-re2/experimental"
)

// rx is a regular expression with "." matching line feeds and ^ and $ only the ends.
//
// A value is a sequence of bytes, but Coraza matches characters, with every invalid byte
// counting as one, and in some cases bytes as well (see rxFacts). Matching bytes is cheaper,
// so chars is used only where the two readings can differ.
type rx struct {
	// bytes matches byte by byte. It is nil if the expression names a non-ASCII character.
	bytes *re2.Regexp
	// chars matches character by character. It is nil if the expression names a byte above
	// 0x7f, as in \xff, which only makes sense bytewise.
	chars func() *re2.Regexp

	byteRetry bool // a value that does not match by characters is tried by bytes
	sameMatch bool // characters and bytes give the same answer, though not the same captures

	minLen   int
	required *LiteralSet // nil if unknown
	literals []string
}

func newRx(expr string, _ fs.FS) (Operator, error) {
	if hasMacro(expr) {
		return &rxMacro{cache: map[string]*rx{}}, nil
	}
	p, err := parseRx(expr)
	if err != nil {
		return nil, err
	}
	o, err := p.compile()
	if err != nil {
		return nil, err
	}
	if p.tree != nil {
		o.minLen = minLength(p.tree)
		if o.literals = requiredLiterals(p.tree.Simplify(), p.bytewise); o.literals != nil {
			o.required = NewLiteralSet(o.literals)
		}
	}
	return o, nil
}

// compileRx is newRx without macros and prefilter.
func compileRx(expr string) (*rx, error) {
	p, err := parseRx(expr)
	if err != nil {
		return nil, err
	}
	return p.compile()
}

// parsedRx is an expression in the form in which it is compiled.
type parsedRx struct {
	text     string // for characters, or for bytes if bytewise
	byteText string // for bytes
	bytewise bool   // the expression names bytes, so the characters of tree are bytes
	tree     *syntax.Regexp
}

// maxCodePoint and maxByte are the ends of the alphabet in the two readings.
const (
	maxCodePoint = `\x{10ffff}`
	maxByte      = `\xff`
)

func parseRx(expr string) (*parsedRx, error) {
	p := &parsedRx{bytewise: namesBytes(expr), byteText: translate(expr, maxByte)}
	p.text = p.byteText
	if !p.bytewise {
		p.text = translate(expr, maxCodePoint)
	}
	if p.parse() == nil {
		return p, nil
	}
	// Fall back to the original in case the translation is at fault.
	p.text = dotAll + expr
	p.byteText = p.text
	if err := p.parse(); err != nil && !p.bytewise {
		return nil, err
	}
	return p, nil // RE2 has the last word on byte expressions
}

func (p *parsedRx) parse() (err error) {
	text := p.text
	if p.bytewise {
		text, _ = bytesAsChars(text)
	}
	p.tree, err = syntax.Parse(text, syntax.Perl)
	return err
}

func (p *parsedRx) compile() (*rx, error) {
	if p.bytewise {
		re, err := experimental.CompileLatin1(p.byteText)
		if err != nil {
			return nil, err
		}
		return &rx{bytes: re}, nil
	}
	facts := inspect(p.tree)
	o := &rx{
		byteRetry: facts.countsChars && !facts.namesChars,
		sameMatch: !facts.countsChars && !facts.mentionsNonASCII,
	}
	// A range such as \x{0080}-\x{10ffff} cannot be written for bytes.
	if !facts.mentionsNonASCII && !strings.Contains(strings.ToLower(p.byteText), maxCodePoint) {
		var err error
		if o.bytes, err = experimental.CompileLatin1(p.byteText); err != nil {
			return nil, err
		}
	} else {
		o.sameMatch = false
	}
	if o.sameMatch {
		// Only captures from a non-ASCII value need it, which is rare.
		o.chars = sync.OnceValue(func() *re2.Regexp {
			if re, err := re2.Compile(p.text); err == nil {
				return re
			}
			return o.bytes
		})
		return o, nil
	}
	re, err := re2.Compile(p.text)
	if err != nil {
		return nil, err
	}
	o.chars = func() *re2.Regexp { return re }
	return o, nil
}

// Negated returns the operator for !@rx, without the second try by bytes.
func (o *rx) Negated() Operator {
	n := *o
	n.byteRetry = false
	return &n
}

func (o *rx) Literals() ([]string, bool) { return o.literals, o.literals != nil }

func (o *rx) Match(in *Input) bool {
	if len(in.Value) < o.minLen || o.required != nil && !o.required.Contains(in.Value) {
		return false
	}
	if o.chars == nil || o.bytes != nil && (o.sameMatch && !in.Capture || isASCII(in.Value)) {
		return find(o.bytes, in, in.Value, nil)
	}
	value, origin := replaceInvalid(in.Value)
	if find(o.chars(), in, value, origin) {
		return true
	}
	if !o.byteRetry || isASCII(in.Value) {
		return false
	}
	if o.bytes != nil {
		return find(o.bytes, in, in.Value, nil)
	}
	value, origin = bytesAsChars(in.Value)
	return find(o.chars(), in, value, origin)
}

// find runs re on value, which stands for in.Value. origin converts an offset in value to one
// in in.Value; nil means they are the same.
func find(re *re2.Regexp, in *Input, value string, origin func(int) int) bool {
	if !in.Capture {
		return re.MatchString(value)
	}
	m := re.FindStringSubmatchIndex(value)
	if m == nil {
		return false
	}
	in.NCaptures = min(len(m)/2, len(in.Captures))
	for i := range in.NCaptures {
		start, end := m[2*i], m[2*i+1]
		switch {
		case start < 0:
			in.Captures[i] = ""
		case origin != nil:
			in.Captures[i] = in.Value[origin(start):origin(end)]
		default:
			in.Captures[i] = in.Value[start:end]
		}
	}
	return true
}

const replacement = "\ufffd"

// replaceInvalid writes every invalid byte as U+FFFD. Go's regexp sees it that way, while
// RE2 lets nothing match such a byte, so that one stray byte would hide an attack.
func replaceInvalid(s string) (string, func(int) int) {
	if utf8.ValidString(s) {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	var ends []int // offsets in the result after each replacement
	for i := 0; i < len(s); {
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			b.WriteString(replacement)
			ends = append(ends, b.Len())
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String(), func(offset int) int {
		n, exact := slices.BinarySearch(ends, offset)
		if exact {
			n++
		}
		return offset - n*(len(replacement)-1)
	}
}

// bytesAsChars writes every byte as the character with the same number.
func bytesAsChars(s string) (string, func(int) int) {
	var b strings.Builder
	b.Grow(2 * len(s))
	for i := range len(s) {
		b.WriteRune(rune(s[i]))
	}
	wide := b.String()
	return wide, func(offset int) int { return utf8.RuneCountInString(wide[:offset]) }
}

// rxMacro is an expression with %{macros}. It is compiled when its expansion is known.
type rxMacro struct {
	negated bool
	mu      sync.Mutex
	cache   map[string]*rx // nil: does not compile
}

// maxExpansions bounds the cache, because clients can influence an expansion.
const maxExpansions = 64

func (o *rxMacro) Negated() Operator { return &rxMacro{negated: true, cache: map[string]*rx{}} }

func (o *rxMacro) Match(in *Input) bool {
	o.mu.Lock()
	re, ok := o.cache[in.Arg]
	o.mu.Unlock()
	if !ok {
		var err error
		if re, err = compileRx(in.Arg); err != nil {
			re = nil
		} else if o.negated {
			re.byteRetry = false
		}
		o.mu.Lock()
		if len(o.cache) >= maxExpansions {
			clear(o.cache)
		}
		o.cache[in.Arg] = re
		o.mu.Unlock()
	}
	return re != nil && re.Match(in)
}
