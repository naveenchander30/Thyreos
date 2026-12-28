package operator

import (
	"fmt"
	"math/rand"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestRequiredLiterals(t *testing.T) {
	tests := []struct {
		expr string
		want []string // nil: no set
	}{
		{`union\s+select`, []string{"select"}},
		{`(?i)UNION`, []string{"union"}},
		{`(?i)sk`, []string{"sk"}}, // folded in ASCII only, so U+212A does not match
		{`(?i)\101sk\p{L}`, nil},   // folded by Unicode here
		{`(?i)\101sk\p{L}ba`, []string{"ba"}},
		{`s(?:elect|leep|et)`, []string{"select", "set", "sleep"}},
		{`colou?r`, []string{"color", "colour"}},
		{`a?`, nil},
		{`(?:abc)?`, nil},
		{`(?:abc)*x`, nil},
		{`(?:abc)+x`, []string{"abcx"}},
		{`(?:abc){2,}`, []string{"abcabc"}},
		{`(?:abc){0,2}`, nil},
		{`x+yz`, []string{"xyz"}},
		{`foo|b`, nil},
		{`foo|bar|`, nil},
		{`foo|[^a]*bar`, []string{"bar", "foo"}},
		{`^ab$`, []string{"ab"}},
		{`a\bb`, []string{"ab"}},
		{`a.b`, nil},
		{`[0-9][a-c]`, []string{"0a", "0b", "0c", "1a", "1b", "1c", "2a", "2b", "2c", "3a", "3b", "3c",
			"4a", "4b", "4c", "5a", "5b", "5c", "6a", "6b", "6c", "7a", "7b", "7c", "8a", "8b", "8c", "9a", "9b", "9c"}},
		{`\xac\xed\x00\x05`, []string{"\xac\xed\x00\x05"}},
		{`caf\x{00e9}s!`, []string{"caf"}},
		{`%{tx.a}abc`, nil},
	}
	for _, tc := range tests {
		op, err := New("rx", tc.expr, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.expr, err)
			continue
		}
		var got []string
		if p, ok := op.(Prefilterable); ok {
			got, _ = p.Literals()
		}
		got = slices.Sorted(slices.Values(got))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.expr, got, tc.want)
		}
	}
}

// sampler writes random texts that match a tree, apart from \b and the like.
type sampler struct {
	rng  *rand.Rand
	byts bool
	out  strings.Builder
}

func (s *sampler) char(r rune) {
	if s.byts {
		s.out.WriteByte(byte(r))
	} else {
		s.out.WriteRune(r)
	}
}

func (s *sampler) visit(re *syntax.Regexp) {
	repeat := func(low, high int) {
		if high < 0 {
			high = low + 2
		}
		for range low + s.rng.Intn(min(high-low, 3)+1) {
			s.visit(re.Sub[0])
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				for range s.rng.Intn(3) {
					r = unicode.SimpleFold(r)
				}
			}
			s.char(r)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return
		}
		i := s.rng.Intn(len(re.Rune)/2) * 2
		low, high := re.Rune[i], re.Rune[i+1]
		if s.rng.Intn(4) != 0 {
			high = min(high, max(low, 0x7e))
		}
		if s.byts {
			low, high = min(low, 0xff), min(high, 0xff)
		}
		s.char(low + s.rng.Int31n(high-low+1))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		s.out.WriteString([]string{"a", " ", "é", "\xff", "'", "\u212a"}[s.rng.Intn(6)])
	case syntax.OpAlternate:
		s.visit(re.Sub[s.rng.Intn(len(re.Sub))])
	case syntax.OpConcat, syntax.OpCapture:
		for _, sub := range re.Sub {
			s.visit(sub)
		}
	case syntax.OpQuest:
		repeat(0, 1)
	case syntax.OpStar:
		repeat(0, -1)
	case syntax.OpPlus:
		repeat(1, -1)
	case syntax.OpRepeat:
		repeat(re.Min, re.Max)
	}
}

var lookalikes = strings.NewReplacer("s", "\u017f", "k", "\u212a", "S", "\u017f", "K", "\u212a")

// TestPrefilterIsSound is the proof by example that no match is ever filtered out: whatever a
// regular expression of the Core Rule Set matches contains one of its literals and has its
// minimum length. The expressions run without their own prefilter.
func TestPrefilterIsSound(t *testing.T) {
	values, err := crsValues()
	if err != nil || len(values) < 5000 {
		t.Fatalf("only %d values: %v", len(values), err)
	}
	const shards = 8
	seen := map[string]bool{}
	var exprs []string
	for _, r := range crsRules(t) {
		if r.name == "rx" && !seen[r.arg] {
			seen[r.arg] = true
			exprs = append(exprs, r.arg)
		}
	}
	for shard := range shards {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			t.Parallel()
			fromCorpus, generated := 0, 0
			step := shards
			if raceEnabled {
				step *= 8
			}
			for i := shard; i < len(exprs); i += step {
				c, g := checkSound(t, exprs[i], values, i)
				fromCorpus += c
				generated += g
			}
			t.Logf("%d matches in the regression inputs, %d in generated text", fromCorpus, generated)
			if !raceEnabled && (fromCorpus == 0 || generated == 0) {
				t.Error("nothing matched")
			}
		})
	}
}

func checkSound(t *testing.T, expr string, values []string, seed int) (fromCorpus, generated int) {
	t.Helper()
	full, err := New("rx", expr, nil)
	if err != nil {
		t.Errorf("%s: %v", expr, err)
		return 0, 0
	}
	bare, err := compileRx(expr)
	if err != nil {
		t.Fatal(err)
	}
	literals, ok := full.(Prefilterable).Literals()
	minLen := full.(*rx).minLen
	if !ok && minLen == 0 {
		return 0, 0
	}
	matches := func(v string) bool {
		if !bare.Match(&Input{Value: v}) {
			return false
		}
		lower := lowerASCII(v)
		if ok && !slices.ContainsFunc(literals, func(l string) bool { return strings.Contains(lower, l) }) {
			t.Errorf("%s matches %q, which has none of its literals %q", expr, v, literals)
		}
		if len(v) < minLen {
			t.Errorf("%s matches %q, shorter than %d", expr, v, minLen)
		}
		if !full.Match(&Input{Value: v}) {
			t.Errorf("%s: %q is filtered out", expr, v)
		}
		return true
	}
	stride := 1
	if raceEnabled {
		stride = 97
	}
	for i := seed % stride; i < len(values); i += stride {
		if matches(values[i]) {
			fromCorpus++
		}
	}
	p, err := parseRx(expr)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(int64(seed)))
	for range max(20, 600/stride) {
		s := sampler{rng: rng, byts: p.bytewise}
		s.visit(p.tree)
		v := s.out.String()
		for _, v := range []string{v, " " + v + " ", strings.ToUpper(v), lookalikes.Replace(v)} {
			if matches(v) {
				generated++
			}
		}
	}
	return fromCorpus, generated
}

// TestCoverage reports how many rules the prefilter can skip.
func TestCoverage(t *testing.T) {
	t.Parallel()
	count := map[string][2]int{}
	literals := 0
	for i, r := range crsRules(t) {
		if raceEnabled && i%8 != 0 {
			continue
		}
		op, err := New(r.name, r.arg, crsFiles(t))
		if err != nil {
			t.Errorf("@%s %s: %v", r.name, r.arg, err)
			continue
		}
		key := r.name
		if r.negated {
			key = "!" + key
		}
		c := count[key]
		c[1]++
		if p, ok := op.(Prefilterable); ok {
			if set, ok := p.Literals(); ok {
				c[0]++
				literals += len(set)
				for _, l := range set {
					if len(l) < 2 || l != lowerASCII(l) {
						t.Errorf("@%s %s: bad literal %q", r.name, r.arg, l)
					}
				}
			} else if testing.Verbose() && key == "rx" {
				t.Logf("none for %.150s", r.arg)
			}
		}
		count[key] = c
	}
	for key, c := range count {
		if c[0] > 0 {
			t.Logf("%-14s %3d of %3d rules have literals", key, c[0], c[1])
		}
	}
	t.Logf("%d literals in all", literals)
	if c := count["rx"]; !raceEnabled && (c[1] < 300 || c[0] < 200) {
		t.Errorf("only %d of %d @rx rules have literals", c[0], c[1])
	}
}
