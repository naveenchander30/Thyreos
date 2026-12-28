package operator

import (
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func unquote(tb testing.TB, s string) string {
	tb.Helper()
	u, err := strconv.Unquote(s)
	if err != nil {
		tb.Fatalf("malformed string %s", s)
	}
	return u
}

// TestCorazaVectors compares with testdata/coraza.txt, which was written by a program that
// ran Coraza's own operators: all of the Core Rule Set's on values from its regression tests,
// and handwritten arguments on random values.
func TestCorazaVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/coraza.txt")
	if err != nil {
		t.Fatal(err)
	}
	files := crsFiles(t)
	var op Operator
	var title string
	matches, misses, group := 0, 0, 0
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		switch {
		case line[0] == '#':
		case f[0] != "":
			if group++; raceEnabled && group%8 != 0 {
				op = nil
				continue
			}
			title = fmt.Sprintf("@%s %.200s negated=%s", f[0], f[1], f[2])
			op, err = New(f[0], unquote(t, f[1]), files)
			if (err != nil) != (f[2] == "error") {
				t.Fatalf("%s: error %v", title, err)
			}
			if n, ok := op.(Negatable); ok && f[2] == "true" {
				op = n.Negated()
			}
		case op == nil:
		default:
			value, want := unquote(t, f[2]), f[1] == "true"
			in := Input{Value: value, Capture: true}
			if got := op.Match(&in); got != want {
				t.Errorf("%s on %q: %v, want %v", title, value, got, want)
			}
			if got := op.Match(&Input{Value: value}); got != want {
				t.Errorf("%s on %q without capture: %v, want %v", title, value, got, want)
			}
			var captures []string
			for _, c := range f[3:] {
				captures = append(captures, unquote(t, c))
			}
			if want && !slices.Equal(in.Captures[:in.NCaptures], captures) {
				t.Errorf("%s on %q: captures %q, want %q", title, value, in.Captures[:in.NCaptures], captures)
			}
			if want {
				matches++
			} else {
				misses++
			}
		}
	}
	if !raceEnabled && (matches < 3000 || misses < 3000) {
		t.Errorf("only %d matches and %d misses", matches, misses)
	}
}

func match(tb testing.TB, name, arg, value string) bool {
	tb.Helper()
	op, err := New(name, arg, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return op.Match(&Input{Value: value, Arg: arg})
}

// The cases are those of ModSecurity's test suite, plus some of its boundary rule.
func TestContainsWord(t *testing.T) {
	tests := []struct {
		arg, value string
		want       bool
	}{
		{"", "", true},
		{"TestCase", "", false},
		{"", "TestCase", true},
		{"abc", "abcdefghi", false},
		{"def", "abcdefghi", false},
		{"ghi", "abcdefghi", false},
		{"abc", "abc def ghi", true},
		{"def", "abc def ghi", true},
		{"ghi", "abc def ghi", true},
		{"def", "abc\x00def ghi", true},
		{"x", " x ", true},
		{"y", "xyz", false},
		{"hiding", "hidingX<-not on word boundary, but is later on->hiding", true},
		{"id", "id9", true}, // only letters extend a word
		{"aa", "aaab aa", true},
	}
	for _, tc := range tests {
		if got := match(t, "containsWord", tc.arg, tc.value); got != tc.want {
			t.Errorf("containsWord %q on %q: %v", tc.arg, tc.value, got)
		}
	}
}

func TestMacros(t *testing.T) {
	tests := []struct {
		name, arg, expanded, value string
		want                       bool
	}{
		{"within", "%{tx.allowed}", "GET POST", "POST", true},
		{"within", "%{tx.allowed}", "GET POST", "PUT", false},
		{"streq", "%{tx.a}", "x", "x", true},
		{"streq", "%{tx.a}", "x", "%{tx.a}", false},
		{"containsWord", "%{tx.a}", "id", "a id", true},
		{"strmatch", "%{tx.a}|41|", "x|41|", "x|41|", true}, // hex is not decoded next to a macro
		{"ge", "%{tx.threshold}", "5", "5", true},
		{"lt", "%{tx.threshold}", "5", "5", false},
		{"rx", "^%{tx.a}$", "^b+$", "bbb", true},
		{"rx", "^%{tx.a}$", "^(b$", "b", false}, // does not compile
		{"rx", "^a%{2}$", "ignored", "a%%", true},
	}
	for _, tc := range tests {
		op, err := New(tc.name, tc.arg, nil)
		if err != nil {
			t.Errorf("%s %s: %v", tc.name, tc.arg, err)
			continue
		}
		if got := op.Match(&Input{Value: tc.value, Arg: tc.expanded}); got != tc.want {
			t.Errorf("%s %s = %s on %q: %v", tc.name, tc.arg, tc.expanded, tc.value, got)
		}
		if p, ok := op.(Prefilterable); ok && hasMacro(tc.arg) {
			if set, ok := p.Literals(); ok {
				t.Errorf("%s %s has literals %q", tc.name, tc.arg, set)
			}
		}
	}
}

func TestRxMacroCacheIsBounded(t *testing.T) {
	op, err := New("rx", "%{tx.a}", nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 100 {
				s := fmt.Sprintf("x%d-%d", g, i)
				if !op.Match(&Input{Value: s, Arg: s}) {
					t.Errorf("%s does not match itself", s)
				}
			}
		})
	}
	wg.Wait()
	if n := len(op.(*rxMacro).cache); n > maxExpansions {
		t.Errorf("%d expansions kept", n)
	}
}

func TestFiles(t *testing.T) {
	files := fstest.MapFS{
		"words.data": {Data: []byte("# comment\r\n\r\nEvil Word\r\n  |41 42|c  \n|23|x\nlast")},
		"ips.data":   {Data: []byte("10.0.0.0/8 # internal\n\n#1.1.1.1\n::1, 192.0.2.1")},
	}
	tests := []struct {
		name, file, value string
		want              bool
	}{
		{"pmFromFile", "words.data", "an evil word", true},
		{"pmf", "./words.data", "xABCx", true},
		{"pmFromFile", "words.data", "comment", false},
		{"pmFromFile", "words.data", "evil", false},
		{"pmFromFile", "words.data", "the last", true},
		{"ipMatchFromFile", "ips.data", "10.9.8.7", true},
		{"ipMatchF", "ips.data", "192.0.2.1", true},
		{"ipMatchF", "ips.data", "1.1.1.1", false},
	}
	for _, tc := range tests {
		op, err := New(tc.name, tc.file, files)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := op.Match(&Input{Value: tc.value}); got != tc.want {
			t.Errorf("%s on %q: %v", tc.name, tc.value, got)
		}
	}
	for _, name := range []string{"pmFromFile", "ipMatchFromFile"} {
		if _, err := New(name, "missing", files); err == nil {
			t.Errorf("%s: no error for a missing file", name)
		}
		if _, err := New(name, "words.data", nil); err == nil {
			t.Errorf("%s: no error without a file system", name)
		}
	}
	if _, err := New("nonsense", "", nil); err == nil {
		t.Error("no error for an unknown operator")
	}
}

func TestLiteralSet(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for round := range 400 {
		letters := "aAbB\x00\xff"[:2+rng.Intn(5)]
		word := func(n int) string {
			b := make([]byte, rng.Intn(n+1))
			for i := range b {
				b[i] = letters[rng.Intn(len(letters))]
			}
			return string(b)
		}
		lits := make([]string, rng.Intn(100))
		for i := range lits {
			lits[i] = word(6)
		}
		set := NewLiteralSet(lits)
		if round%2 == 1 { // force the compact states, which small sets do not need
			set.dense = 1
			set.table = set.table[:1<<set.shift]
		}
		for range 20 {
			text := word(30)
			checkLiteralSet(t, set, lits, text)
		}
	}
}

// checkLiteralSet compares a set with a search for each literal on its own.
func checkLiteralSet(t *testing.T, set *LiteralSet, lits []string, text string) {
	t.Helper()
	found := make([]uint64, set.Words())
	set.Scan(text, found)
	lower := lowerASCII(text)
	start, end := -1, -1
	for i, lit := range lits {
		at := -1
		if lit != "" {
			at = strings.Index(lower, lowerASCII(lit))
		}
		if got := found[i/64]>>(i%64)&1 == 1; got != (at >= 0) {
			t.Fatalf("Scan(%q): %q reported %v", text, lit, got)
		}
		if at >= 0 && (start < 0 || at < start || at == start && at+len(lit) > end) {
			start, end = at, at+len(lit)
		}
	}
	if got := set.Contains(text); got != (start >= 0) {
		t.Fatalf("Contains(%q) of %q: %v", text, lits, got)
	}
	s, e, ok := set.Find(text)
	if ok != (start >= 0) || ok && (s != start || e != end) {
		t.Fatalf("Find(%q) of %q: %d, %d, %v, want %d, %d", text, lits, s, e, ok, start, end)
	}
}

func TestLiteralSetLarge(t *testing.T) {
	var lits []string
	for i := range 20000 {
		lits = append(lits, fmt.Sprintf("Word-%d-end", i*i))
	}
	set := NewLiteralSet(lits)
	if int(set.dense) == len(set.label) {
		t.Fatal("the set is too small to use compact states")
	}
	for i := 0; i < len(lits); i += 997 {
		checkLiteralSet(t, set, lits, "x word-1"+lits[i]+" word-"+lits[(i*7)%len(lits)])
	}
	found := make([]uint64, set.Words())
	text := strings.Repeat("a word-144-end b", 50)
	if n := testing.AllocsPerRun(10, func() { set.Scan(text, found) }); n != 0 {
		t.Errorf("Scan allocates %v times", n)
	}
}

// TestHostileValues uses values on which a naive implementation takes minutes.
func TestHostileValues(t *testing.T) {
	const n = 1 << 18
	as := strings.Repeat("a", n)
	tests := []struct{ name, arg, value string }{
		{"contains", as[:n/2] + "b", as},
		{"within", as, as[:n/2] + "b"},
		{"containsWord", as[:n/2], as},
		{"pm", as[:1000] + "b " + as[:999] + "c", as},
		{"rx", `(?i)(a+)+$|(a|aa)+b`, as},
		{"rx", `.{3}[^a]é`, strings.Repeat("\xff", n)},
		{"detectSQLi", "", strings.Repeat("div.", n/4)},
		{"detectSQLi", "", strings.Repeat("a`", n/2)},
		{"detectSQLi", "", strings.Repeat(strings.Repeat("a.", 100)+" ", n/200)},
		{"detectXSS", "", strings.Repeat("<a ", n/3)},
		{"detectXSS", "", strings.Repeat("<!--", n/4)},
		{"validateUrlEncoding", "", strings.Repeat("%41", n/3)},
		{"eq", "1", strings.Repeat("0", n)},
	}
	for i, tc := range tests {
		t.Run(fmt.Sprintf("%s%d", tc.name, i), func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			match(t, tc.name, tc.arg, tc.value)
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

func FuzzOperators(f *testing.F) {
	f.Add("a|41|b c", "xaAb")
	f.Add(`(?i)[^\S\]a-k]+\x{e9}`, "k\xffé")
	f.Add(`(?i)(?P<n>s\x6b)\Q.k\E|\xff`, "\u212as.K")
	f.Add("1-5,32", "\x00")
	f.Add("%{tx.a}", "9223372036854775808")
	f.Add("10.0.0.0/8,::1", "10.1.1.1")
	f.Fuzz(func(t *testing.T, arg, value string) {
		if len(arg) > 200 || len(value) > 2000 {
			return
		}
		for name := range builders {
			op, err := New(name, arg, fstest.MapFS{"f": {Data: []byte(arg)}})
			if err != nil {
				continue
			}
			with := Input{Value: value, Arg: arg, Capture: true}
			got := op.Match(&with)
			if got != op.Match(&Input{Value: value, Arg: arg}) {
				t.Errorf("@%s %q on %q depends on Capture", name, arg, value)
			}
			if p, ok := op.(Prefilterable); ok && got {
				lits, ok := p.Literals()
				lower := lowerASCII(value)
				if ok && !slices.ContainsFunc(lits, func(l string) bool { return strings.Contains(lower, l) }) {
					t.Errorf("@%s %q matches %q without a literal of %q", name, arg, value, lits)
				}
			}
		}
		if bare, err := compileRx(arg); err == nil {
			full, err := New("rx", arg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if a, b := bare.Match(&Input{Value: value}), full.Match(&Input{Value: value, Arg: arg}); a != b {
				t.Errorf("rx %q on %q: %v without prefilter, %v with it", arg, value, a, b)
			}
		}
	})
}

const (
	benchPlain  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0"
	benchAttack = "1' UNION ALL SELECT username, password FROM users WHERE 1=1 -- <script>alert(1)</script>"
)

func BenchmarkOperators(b *testing.B) {
	const sqli = `(?i)union.*?select.*?from`
	ops := []struct{ label, name, arg string }{
		{"rx", "rx", sqli},
		{"rxWithoutLiterals", "rx", `^[^:]*[a-z0-9]+[^a-z]$`},
		{"pmFromFile", "pmFromFile", "lfi-os-files.data"},
		{"detectSQLi", "detectSQLi", ""},
		{"detectXSS", "detectXSS", ""},
		{"validateByteRange", "validateByteRange", "1-255"},
	}
	for _, o := range ops {
		op, err := New(o.name, o.arg, crsFiles(b))
		if err != nil {
			b.Fatal(err)
		}
		for _, v := range []struct{ label, value string }{{"plain", benchPlain}, {"attack", benchAttack}} {
			b.Run(o.label+"/"+v.label, func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(v.value)))
				in := Input{Value: v.value}
				for b.Loop() {
					op.Match(&in)
				}
			})
		}
	}
	bare, err := compileRx(sqli)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("rxNoPrefilter/plain", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			bare.Match(&Input{Value: benchPlain})
		}
	})
}

// BenchmarkScanCRS scans for the literals of every rule, as the engine's prefilter does.
func BenchmarkScanCRS(b *testing.B) {
	var lits []string
	for _, r := range crsRules(b) {
		op, err := New(r.name, r.arg, crsFiles(b))
		if err != nil {
			b.Fatal(err)
		}
		if p, ok := op.(Prefilterable); ok && !r.negated {
			set, _ := p.Literals()
			lits = append(lits, set...)
		}
	}
	set := NewLiteralSet(lits)
	b.Logf("%d literals, %d states, %d with a table row", len(lits), len(set.label), set.dense)
	found := make([]uint64, set.Words())
	for _, v := range []struct{ label, value string }{{"plain", benchPlain}, {"attack", benchAttack}} {
		b.Run(v.label, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(v.value)))
			for b.Loop() {
				clear(found)
				set.Scan(v.value, found)
			}
		})
	}
}
