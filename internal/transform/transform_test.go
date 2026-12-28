package transform

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"
)

type vector struct{ name, in, want string }

// vectors reads testdata/coraza.txt. It was written by a program that ran Coraza's own
// functions on handwritten fragments in random order.
func vectors(tb testing.TB) []vector {
	tb.Helper()
	data, err := os.ReadFile("testdata/coraza.txt")
	if err != nil {
		tb.Fatal(err)
	}
	var out []vector
	for line := range strings.Lines(string(data)) {
		if line[0] == '#' {
			continue
		}
		f := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(f) != 3 {
			tb.Fatalf("malformed line %q", line)
		}
		in, err1 := strconv.Unquote(f[1])
		want, err2 := strconv.Unquote(f[2])
		if err1 != nil || err2 != nil {
			tb.Fatalf("malformed line %q", line)
		}
		out = append(out, vector{f[0], in, want})
	}
	return out
}

func lookup(tb testing.TB, name string) Func {
	tb.Helper()
	f, ok := Lookup(name)
	if !ok {
		tb.Fatalf("no transformation %q", name)
	}
	return f
}

func TestCorazaVectors(t *testing.T) {
	tested := map[string]int{}
	for _, v := range vectors(t) {
		tested[v.name]++
		if got := lookup(t, v.name)(v.in); got != v.want {
			t.Errorf("%s(%q) = %q, want %q", v.name, v.in, got, v.want)
		}
	}
	for name := range funcs {
		if tested[name] < 100 && !strings.HasPrefix(name, "normalise") {
			t.Errorf("%s has only %d vectors", name, tested[name])
		}
	}
}

func TestLookup(t *testing.T) {
	for _, name := range []string{"urlDecodeUni", "URLDECODEUNI", "utf8toUnicode", "normalisePath", "normalizePathWin"} {
		lookup(t, name)
	}
	for _, name := range []string{"", "none", "t:lowercase", "rot13"} {
		if _, ok := Lookup(name); ok {
			t.Errorf("Lookup(%q) succeeded", name)
		}
	}
	if a, b := lookup(t, "normalisePath")("/a/../b"), lookup(t, "normalizePath")("/a/../b"); a != "/b" || a != b {
		t.Errorf("the two spellings differ: %q, %q", a, b)
	}
}

func TestDecoding(t *testing.T) {
	tests := []vector{
		{"urlDecodeUni", "%u0027%uff1cscript%3E+x", "'<script> x"},
		{"urlDecodeUni", "100%zz %u12 %", "100%zz %u12 %"},
		{"urlDecode", "%u0027", "%u0027"},
		{"jsDecode", `\x3c\u{0000003c}\uFF1c\74\8`, "<<<<8"},
		{"cssDecode", "ja\\vascript\\3a  x\\\nY\\", "javascript: xY"},
		{"htmlEntityDecode", "&lt;&#x3C&#60;&colon;&nope;&nGt;", "<<<:&nope;\u226b\u20d2"},
		{"htmlEntityDecode", "&#x100000041;", "\ufffd"}, // must not overflow to "A"
		{"cmdLine", `C^A"t"  ,/etc/PASSWD ;(id)`, "cat/etc/passwd(id)"},
		{"removeComments", "a/*x*/b--c\nd#e", "ab\nd"},
		{"replaceComments", "un/**/ion/*", "un ion "},
		{"utf8toUnicode", "\xc0\xafé\xff", "%u002f%u00e9\xff"},
		{"normalizePath", "/a//b/./../c/", "/a/c/"},
		{"normalizePathWin", `C:\dir\..\web.config::$DATA`, "C:/web.config"},
		{"md5", "", "\xd4\x1d\x8c\xd9\x8f\x00\xb2\x04\xe9\x80\x09\x98\xec\xf8\x42\x7e"},
		{"length", "é", "2"},
	}
	for _, tc := range tests {
		if got := lookup(t, tc.name)(tc.in); got != tc.want {
			t.Errorf("%s(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func sameString(a, b string) bool {
	return len(a) == len(b) && (a == "" || unsafe.StringData(a) == unsafe.StringData(b))
}

// These always produce new text. base64 decoding always shortens it.
var alwaysNew = map[string]bool{
	"base64decode": true, "base64decodeext": true, "base64encode": true, "hexdecode": true,
	"hexencode": true, "length": true, "md5": true, "sha1": true,
}

func TestUnchangedDoesNotAllocate(t *testing.T) {
	const plain = "just.some/plain-text_with*safe=characters&123?x"
	for name, f := range funcs {
		in := plain
		switch {
		case alwaysNew[name]:
			continue
		case name == "uppercase":
			in = strings.ToUpper(in)
		case name == "urlencode":
			in = "abc*XYZ019"
		}
		if got := f(in); !sameString(got, in) {
			t.Errorf("%s does not return its argument: %q", name, got)
		}
		if n := testing.AllocsPerRun(20, func() { f(in) }); n != 0 {
			t.Errorf("%s allocates %v times", name, n)
		}
	}
}

// TestLinear runs inputs that are quadratic for a careless implementation: at 1 MiB that
// would take minutes.
func TestLinear(t *testing.T) {
	const size = 1 << 20
	units := []string{"%", "%u", "+", `\`, `\u{`, `\u{0`, "&", "&#", "&#x1", "&a", "/*", "<!--", "--",
		"-", "../", "a/../", "a/", "/", ":", " ./", ". ", " ", "\xc2", "\xe0\x80", "\x00", "a"}
	for name, f := range funcs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			for _, u := range units {
				f(strings.Repeat(u, size/len(u)))
			}
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

func FuzzTransform(f *testing.F) {
	for i, v := range vectors(f) {
		if i%20 == 0 {
			f.Add(v.in)
		}
	}
	f.Fuzz(func(t *testing.T, in string) {
		before := strings.Clone(in)
		for name, fn := range funcs {
			out := fn(in)
			if in != before {
				t.Fatalf("%s changed its argument", name)
			}
			if out == in && !alwaysNew[name] && !sameString(out, in) {
				t.Errorf("%s(%q) returned a copy", name, in)
			}
			if out != fn(before) {
				t.Errorf("%s(%q) is not deterministic", name, in)
			}
			if len(out) > 4*len(in)+40 {
				t.Errorf("%s(%q) grew to %d bytes", name, in, len(out))
			}
		}
	})
}

func BenchmarkTransform(b *testing.B) {
	inputs := []struct{ name, text string }{
		{"plain", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0"},
		{"attack", `%3Cscript%3E&lt;img src=x%20onerror\x3d\u0061lert(1)&gt;/**/ uni/**/on+sel\65 ct%20C:\a\..\b`},
	}
	for _, name := range []string{"urlDecodeUni", "htmlEntityDecode", "jsDecode", "cssDecode", "lowercase",
		"removeNulls", "utf8toUnicode", "cmdLine", "compressWhitespace", "removeWhitespace",
		"replaceComments", "normalizePath", "escapeSeqDecode"} {
		f := lookup(b, name)
		for _, in := range inputs {
			b.Run(name+"/"+in.name, func(b *testing.B) {
				b.SetBytes(int64(len(in.text)))
				b.ReportAllocs()
				for b.Loop() {
					f(in.text)
				}
			})
		}
	}
}
