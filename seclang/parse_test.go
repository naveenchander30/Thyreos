package seclang

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func mustParse(t *testing.T, text string) *File {
	t.Helper()
	f, err := Parse(nil, "test.conf", text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return f
}

// one parses text that holds a single item.
func one[T Item](t *testing.T, text string) T {
	t.Helper()
	f := mustParse(t, text)
	if len(f.Items) != 1 {
		t.Fatalf("got %d items, want 1", len(f.Items))
	}
	v, ok := f.Items[0].(T)
	if !ok {
		t.Fatalf("got a %T", f.Items[0])
	}
	return v
}

func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

func TestOperator(t *testing.T) {
	for _, tc := range []struct {
		in   string // as written between the double quotes
		want Operator
	}{
		{`@rx ^a$`, Operator{Name: "rx", Arg: `^a$`}},
		{`^a$`, Operator{Name: "rx", Arg: `^a$`}},
		{`!^a$`, Operator{Name: "rx", Negate: true, Arg: `^a$`}},
		{`!@rx a`, Operator{Name: "rx", Negate: true, Arg: `a`}},
		{`! @eq 1`, Operator{Name: "eq", Negate: true, Arg: `1`}},
		{`@rx \"a\"`, Operator{Name: "rx", Arg: `"a"`}},
		{`@rx \\\"`, Operator{Name: "rx", Arg: `\\"`}},
		{`@rx a\\`, Operator{Name: "rx", Arg: `a\\`}},
		{`@rx \x5c\d\\.\'#`, Operator{Name: "rx", Arg: `\x5c\d\\.\'#`}},
		{`@rx  a, 'b' `, Operator{Name: "rx", Arg: `a, 'b' `}},
		{`@detectSQLi`, Operator{Name: "detectsqli"}},
		{`@pm  a b `, Operator{Name: "pm", Arg: `a b`}},
		{`@within %{tx.x} `, Operator{Name: "within", Arg: `%{tx.x} `}},
		{`user@example`, Operator{Name: "rx", Arg: `user@example`}},
		{``, Operator{Name: "rx"}},
	} {
		r := one[*Rule](t, `SecRule ARGS "`+tc.in+`" "id:1"`)
		if r.Operator != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.in, r.Operator, tc.want)
		}
	}
}

func TestVariables(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []Variable
	}{
		{`args`, []Variable{{Collection: "ARGS"}}},
		{`ARGS|!ARGS:Foo|&TX:Bar_1`, []Variable{
			{Collection: "ARGS"},
			{Collection: "ARGS", Exclude: true, Selector: "foo"},
			{Collection: "TX", Count: true, Selector: "bar_1"}}},
		{`ARGS,ARGS_NAMES`, []Variable{{Collection: "ARGS"}, {Collection: "ARGS_NAMES"}}},
		{`ARGS:/^A|b:c,d$/|TX:1`, []Variable{
			{Collection: "ARGS", Regex: true, Selector: "^A|b:c,d$"},
			{Collection: "TX", Selector: "1"}}},
		{`ARGS:/a\/b/`, []Variable{{Collection: "ARGS", Regex: true, Selector: `a\/b`}}},
		{`ARGS:'/A b|c/'|TX:'X|y'`, []Variable{
			{Collection: "ARGS", Regex: true, Selector: "A b|c"},
			{Collection: "TX", Selector: "x|y"}}},
		{`ARGS:json.a:b`, []Variable{{Collection: "ARGS", Selector: "json.a:b"}}},
		{`XML:/*|XML://@*`, []Variable{
			{Collection: "XML", Selector: "/*"}, {Collection: "XML", Selector: "//@*"}}},
		{`XML:/Soap/Body|ARGS`, []Variable{
			{Collection: "XML", Selector: "/Soap/Body"}, {Collection: "ARGS"}}},
	} {
		got, err := ParseVariables(tc.in)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %+v, %v\nwant %+v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{``, `|`, `ARGS|`, `ARGS:`, `ARGS:|TX`, `!`, `&!ARGS`, `AR GS`, `ARGS:/a`,
		`ARGS:/a\/`, `ARGS:/a/b`, `ARGS://`, `ARGS:'a`, `ARGS:'a'b`, `1ARGS`, `ARGS.x`} {
		if got, err := ParseVariables(in); err == nil {
			t.Errorf("%q: accepted as %+v", in, got)
		}
	}
}

func TestActions(t *testing.T) {
	r := one[*Rule](t, `SecRule ARGS "a" "id:'200013', phase:response ,deny,status:'400',capture,multiMatch, \
	    msg:'It\'s a, \"b\": c',logdata:%{MATCHED_VAR} found,tag:'a',tag:b/c:d,ver:'v/1',rev:2,maturity:9,accuracy:8,\
	    severity:'critical',nolog,skipAfter:END-X,initcol:ip=%{REMOTE_ADDR}_x,\
	    setvar:'tx.A_%{MATCHED_VAR_NAME}=+%{tx.B}',setvar:!TX.x,setvar:tx.flag,setvar:tx.n=-5,setvar:tx.s=-none-,\
	    setvar:'tx.e=',setvar:'tx.k=a=b, c',\
	    ctl:ruleremovetargetbyid=942100-942200;ARGS:/^x|y:/,ctl:ruleRemoveByTag=a;b,ctl:ruleEngine=Off"`)
	want := &Rule{
		Pos: Pos{"test.conf", 1}, ID: 200013, Phase: 4,
		Variables: []Variable{{Collection: "ARGS"}}, Operator: Operator{Name: "rx", Arg: "a"},
		Capture: true, MultiMatch: true,
		Msg: `It's a, "b": c`, LogData: "%{MATCHED_VAR} found", Severity: 2,
		Tags: []string{"a", "b/c:d"}, Ver: "v/1",
		Disposition: Deny, Status: 400, SkipAfter: "END-X",
		InitCols: []string{"ip=%{REMOTE_ADDR}_x"},
		SetVars: []SetVar{
			{"TX", "a_%{matched_var_name}", Add, "%{tx.B}"},
			{"TX", "x", Unset, ""},
			{"TX", "flag", Assign, "1"},
			{"TX", "n", Subtract, "5"},
			{"TX", "s", Assign, "-none-"},
			{"TX", "e", Assign, ""},
			{"TX", "k", Assign, "a=b, c"},
		},
		Ctls: []Ctl{
			{"ruleRemoveTargetById", "942100-942200", "ARGS:/^x|y:/"},
			{"ruleRemoveByTag", "a;b", ""},
			{"ruleEngine", "Off", ""},
		},
	}
	equal(t, r, want)
}

func TestDefaults(t *testing.T) {
	type result struct {
		D          Disposition
		Status     int
		Log, Audit bool
		T          string
	}
	const deny2 = `SecDefaultAction "phase:2,deny,status:429,nolog,auditlog,t:lowercase"` + "\n"
	for _, tc := range []struct {
		name, before, actions string
		want                  result
	}{
		{"nothing", "", "", result{Pass, 403, true, true, ""}},
		{"block without default", "", ",block", result{Pass, 403, true, true, ""}},
		{"inherited", deny2, "", result{Deny, 429, false, true, "lowercase"}},
		{"block", deny2, ",block,status:500", result{Deny, 500, false, true, "lowercase"}},
		{"own action wins", deny2, ",pass", result{Pass, 429, false, true, "lowercase"}},
		{"last action wins", deny2, ",block,drop", result{Drop, 429, false, true, "lowercase"}},
		{"block last", deny2, ",allow,block", result{Deny, 429, false, true, "lowercase"}},
		{"other phase", deny2, ",phase:1,block", result{Pass, 403, true, true, ""}},
		{"transforms add", deny2, ",t:urlDecodeUni", result{Deny, 429, false, true, "lowercase,urldecodeuni"}},
		{"t:none", deny2, ",t:trim,t:none,t:length", result{Deny, 429, false, true, "length"}},
		{"log keeps audit", deny2, ",log,noauditlog", result{Deny, 429, true, false, "lowercase"}},
		{"nolog", "", ",nolog", result{Pass, 403, false, false, ""}},
		{"nolog,auditlog", "", ",auditlog,nolog", result{Pass, 403, false, true, ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := one[*Rule](t, tc.before+`SecAction "id:1`+tc.actions+`"`)
			equal(t, result{r.Disposition, r.Status, r.Log, r.AuditLog, strings.Join(r.Transforms, ",")}, tc.want)
			if !r.Unconditional || r.Severity != -1 {
				t.Errorf("Unconditional %v, Severity %d", r.Unconditional, r.Severity)
			}
		})
	}

	t.Run("only later rules", func(t *testing.T) {
		f := mustParse(t, "SecAction id:1,block\n"+deny2+"SecAction id:2,block\nSecAction id:3,t:trim\nSecAction id:4,t:length")
		var got []string
		for _, i := range f.Items {
			r := i.(*Rule)
			got = append(got, fmt.Sprint(r.Disposition, r.Transforms))
		}
		equal(t, got, []string{"0 []", "1 [lowercase]", "1 [lowercase trim]", "1 [lowercase length]"})
	})
}

func TestChain(t *testing.T) {
	r := one[*Rule](t, `
SecDefaultAction "phase:3,deny,log,t:trim"
SecRule ARGS "a" "id:1,phase:3,block,t:none,nolog,chain"
  # a comment between the links
  SecRule ARGS "b" "chain,t:lowercase,setvar:tx.a=1"

    SecRule ARGS "c"
`)
	a, b, c := r, r.Chain, r.Chain.Chain
	if a.Disposition != Deny || a.Status != 403 || a.Log || a.Transforms != nil || a.Line != 3 {
		t.Errorf("first: %+v", a)
	}
	if b.Phase != 3 || b.Disposition != Pass || b.ID != 0 || !b.Log || b.Line != 5 || !reflect.DeepEqual(b.Transforms, []string{"trim", "lowercase"}) {
		t.Errorf("second: %+v", b)
	}
	if c.Phase != 3 || c.Line != 7 || c.Chain != nil || c.Severity != -1 || !reflect.DeepEqual(c.Transforms, []string{"trim"}) {
		t.Errorf("third: %+v", c)
	}
}

func TestLines(t *testing.T) {
	for _, tc := range []struct{ name, in, arg, msg string }{
		{"words stay apart", "SecRule ARGS \"x\" \\\n  \"id:1,msg:'a\\\n  b, \\\n c'\"", "x", "a b, c"},
		{"unindented joins", "SecRule ARGS \"x\" \"id:1,msg:'a\\\nb'\"", "x", "ab"},
		{"pattern joins as written", "SecRule ARGS \"@rx a|\\\n   b \\\n\tc\" \"id:1,msg:m\"", "a|b c", "m"},
		{"word list", "SecRule ARGS \"@pm a\\\n   b\" \"id:1,msg:m\"", "a b", "m"},
		{"hash in operator", "SecRule ARGS \"@rx a\\\n#b\" \"id:1,msg:m\"", "a#b", "m"},
		{"comment in actions", "SecRule ARGS \"x\" \"id:1,\\\n  #deny,\\\n  msg:m\"", "x", "m"},
		{"CRLF, tabs, BOM", "\ufeffSecRule\tARGS\t\"x\"\t\\\r\n\t\"id:1,msg:m\"\r\n", "x", "m"},
		{"blanks after backslash", "SecRule ARGS \"x\" \\  \n \"id:1,msg:m\"", "x", "m"},
		{"empty line ends", "SecRule ARGS \"x\" \"id:1,msg:m\" \\\n\n# end\\\n", "x", "m"},
		{"end of input ends", "SecRule ARGS \"x\" \"id:1,msg:m\"\\", "x", "m"},
		{"single quotes and case", `secRULE "ARGS" '@rx a"\'b' 'id:1,msg:m'`, `a"'b`, "m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := one[*Rule](t, tc.in)
			equal(t, []string{r.Operator.Arg, r.Msg}, []string{tc.arg, tc.msg})
		})
	}
	f := mustParse(t, "# c\n\n\\\nSecMarker \\\n  \"A B\"\n#x \\\nSecMarker C")
	equal(t, f.Items, []Item{&Marker{Pos{"test.conf", 3}, "A B"}, &Marker{Pos{"test.conf", 7}, "C"}})
}

func TestDirectives(t *testing.T) {
	f := mustParse(t, `secruleengine On
SecAuditLogRelevantStatus "^(?:(5|4)\d\"$)"
SecResponseBodyMimeType text/plain  text/html
SecResponseBodyMimeTypesClear
SecRuleRemoveById "1 2-3" 4
SecRuleRemoveByMsg "a b"
SecRuleUpdateActionById 5 "deny, status:404"
SecRuleUpdateTargetById 6 7-8 "!ARGS:a|ARGS:b"
SecRuleUpdateTargetByTag "OWASP_CRS" "!ARGS:/x|y/"
SecRuleUpdateTargetByMsg "Some msg" !ARGS:z`)
	at := func(n int) Pos { return Pos{"test.conf", n} }
	ab := []Variable{{Collection: "ARGS", Exclude: true, Selector: "a"}, {Collection: "ARGS", Selector: "b"}}
	equal(t, f.Items, []Item{
		&Directive{at(1), "SecRuleEngine", []string{"On"}},
		&Directive{at(2), "SecAuditLogRelevantStatus", []string{`^(?:(5|4)\d"$)`}},
		&Directive{at(3), "SecResponseBodyMimeType", []string{"text/plain", "text/html"}},
		&Directive{at(4), "SecResponseBodyMimeTypesClear", []string{}},
		&Directive{at(5), "SecRuleRemoveById", []string{"1", "2-3", "4"}},
		&Directive{at(6), "SecRuleRemoveByMsg", []string{"a b"}},
		&Directive{at(7), "SecRuleUpdateActionById", []string{"5", "deny, status:404"}},
		&UpdateTarget{at(8), "id", "6", ab},
		&UpdateTarget{at(8), "id", "7-8", ab},
		&UpdateTarget{at(9), "tag", "OWASP_CRS", []Variable{{Collection: "ARGS", Exclude: true, Regex: true, Selector: "x|y"}}},
		&UpdateTarget{at(10), "msg", "Some msg", []Variable{{Collection: "ARGS", Exclude: true, Selector: "z"}}},
	})
}

func TestErrors(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\n\nSecFoo On", `test.conf:3: unknown directive "SecFoo"`},
		{`SecRuleScript x.lua`, `unknown directive`},
		{`SecRule ARGS`, `got 1 arguments`},
		{`SecRule ARGS "a" "id:1" "deny"`, `got 4 arguments`},
		{`SecRule ARGS "a`, `quote is never closed`},
		{`SecRule ARGS "a"b" "id:1"`, `text after a closing quote`},
		{`SecRule ARGS "a" "deny"`, `id missing`},
		{`SecRule ARGS "a"`, `id missing`},
		{`SecAction "phase:1,pass"`, `id missing`},
		{`SecAction ""`, `non-empty`},
		{`SecRule !ARGS:a "a" "id:1"`, `never match`},
		{`SecRule ARGS "@" "id:1"`, `operator name`},
		{`SecAction "id:0"`, `positive`},
		{`SecAction "id:-5"`, `invalid number`},
		{`SecAction "id:99999999999999999999"`, `out of range`},
		{`SecAction "id:1,id:2"`, `twice`},
		{"SecAction id:7\n\nSecAction \\\n id:7", `test.conf:3: SecAction: id 7 is already used at test.conf:1`},
		{`SecAction "id:1,frobnicate"`, `action "frobnicate": unknown action`},
		{`SecAction "id:1,redirect:http://x"`, `not supported`},
		{`SecAction "id:1,skip:2"`, `not supported`},
		{`SecAction "id:1,allow:phase"`, `not supported`},
		{`SecAction "id:1,,pass"`, `stray comma`},
		{`SecAction "id:1,pass,"`, `stray comma`},
		{`SecAction "id:1,msg:'a' deny"`, `missing comma`},
		{`SecAction "id:1,msg:'a"`, `never closed`},
		{`SecAction "id:1,msg"`, `argument missing`},
		{`SecAction "id:1,deny:x"`, `takes no argument`},
		{`SecAction "id:1,capture:x"`, `takes no argument`},
		{`SecAction "id:1,phase:6"`, `invalid phase`},
		{`SecAction "id:1,severity:8"`, `invalid severity`},
		{`SecAction "id:1,status:42"`, `invalid status`},
		{`SecAction "id:1,t:a-b"`, `invalid transformation`},
		{`SecAction "id:1,setvar:x=1"`, `collection.name`},
		{`SecAction "id:1,setvar:!tx.a=1"`, `takes no value`},
		{`SecAction "id:1,initcol:ip"`, `collection=key`},
		{`SecAction "id:1,ctl:fooEngine=On"`, `unknown option "fooEngine"`},
		{`SecAction "id:1,ctl:ruleEngine"`, `value missing`},
		{`SecAction "id:1,ctl:ruleEngine=Maybe"`, `must be one of`},
		{`SecAction "id:1,ctl:ruleRemoveById=x"`, `invalid number`},
		{`SecAction "id:1,ctl:ruleRemoveTargetById=1"`, `invalid target`},
		{`SecAction "id:1,ctl:ruleRemoveTargetByTag=a;!ARGS:x"`, `one plain target`},
		{"\nSecAction id:1,chain\n", `test.conf:2: chain is not followed`},
		{"SecAction id:1,chain\nSecMarker X", `test.conf:1: chain is not followed`},
		{"SecAction id:1,chain\nSecRule ARGS a deny", `only the first rule`},
		{"SecAction id:1,chain\nSecRule ARGS a skipAfter:X", `only the first rule`},
		{"SecAction id:1,chain\nSecRule ARGS a phase:3", `differs from phase 2`},
		{`SecDefaultAction "pass"`, `phase is required`},
		{`SecDefaultAction "phase:1,log"`, `disruptive action`},
		{`SecDefaultAction "phase:1,block"`, `no meaning`},
		{`SecDefaultAction "phase:1,pass,tag:x"`, `not supported here`},
		{"SecDefaultAction phase:1,pass\nSecDefaultAction phase:1,deny", `test.conf:2: SecDefaultAction: already given`},
		{`SecRuleEngine`, `argument missing`},
		{`SecRuleRemoveById 5-3`, `invalid id range`},
		{`SecRuleUpdateTargetById x ARGS`, `invalid number`},
		{`SecRuleUpdateTargetById " " ARGS`, `want rule ids`},
		{`SecRuleUpdateTargetByTag a`, `want 2`},
		{`Include x.conf`, `no file system`},
	} {
		_, err := Parse(nil, "test.conf", tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q\ngot  %v\nwant %s", tc.in, err, tc.want)
			continue
		}
		if e := (*Error)(nil); !errors.As(err, &e) || e.Line == 0 {
			t.Errorf("%q: no position in %v", tc.in, err)
		}
	}
}

func TestInclude(t *testing.T) {
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	fsys := fstest.MapFS{
		"a/main.conf":    file("SecMarker main\nInclude rules/*.conf\nInclude \"/top.conf\"\nInclude ../top.conf"),
		"a/rules/2.conf": file("SecMarker two"),
		"a/rules/1.conf": file("\nSecMarker one"),
		"a/rules/x.data": file("ignored"),
		"top.conf":       file("SecMarker top"),
		"loop1.conf":     file("Include loop2.conf"),
		"loop2.conf":     file("\nInclude loop1.conf"),
		"bad.conf":       file("\n\nSecBad"),
		"open.conf":      file("SecAction id:1,chain"),
		"def.conf":       file("SecDefaultAction phase:2,deny"),
	}
	f, err := Parse(fsys, "inline", "Include a/main.conf\nSecMarker end")
	if err != nil {
		t.Fatal(err)
	}
	equal(t, f.Items, []Item{
		&Marker{Pos{"a/main.conf", 1}, "main"},
		&Marker{Pos{"a/rules/1.conf", 2}, "one"},
		&Marker{Pos{"a/rules/2.conf", 1}, "two"},
		&Marker{Pos{"top.conf", 1}, "top"},
		&Marker{Pos{"top.conf", 1}, "top"},
		&Marker{Pos{"inline", 2}, "end"},
	})

	f, err = Parse(fsys, "inline", "Include def.conf\nSecAction id:1")
	if err != nil || f.Items[0].(*Rule).Disposition != Deny {
		t.Errorf("SecDefaultAction of an included file does not reach the includer: %v", err)
	}
	if f, err = Parse(fsys, "inline", "Include a/*.none"); err != nil || len(f.Items) != 0 {
		t.Errorf("empty glob: %v", err)
	}

	for _, tc := range []struct{ in, want string }{
		{"Include loop1.conf", "loop2.conf:2: Include: loop1.conf includes itself"},
		{"Include bad.conf", "bad.conf:3: unknown directive"},
		{"Include open.conf\nSecRule ARGS a", "open.conf:1: chain is not followed"},
		{"SecAction id:1,chain\nInclude top.conf", "inline:1: chain is not followed"},
		{"Include none.conf", "inline:1: Include: \"none.conf\": file does not exist"},
		{"Include nodir/*.conf", "file does not exist"},
		{"Include ../../etc/passwd", "file does not exist"},
		{"Include a/[", "syntax error in pattern"},
		{"Include a", "inline:1: Include"},
		{"Include", "want 1"},
	} {
		if _, err := Parse(fsys, "inline", tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q\ngot  %v\nwant %s", tc.in, err, tc.want)
		}
	}
}

func TestIncludeLimits(t *testing.T) {
	t.Parallel()
	deep := fstest.MapFS{}
	for i := range 40 {
		deep[fmt.Sprintf("%d.conf", i)] = &fstest.MapFile{Data: fmt.Appendf(nil, "Include %d.conf", i+1)}
	}
	if _, err := Parse(deep, "inline", "Include 0.conf"); err == nil || !strings.Contains(err.Error(), "levels deep") {
		t.Errorf("deep: %v", err)
	}
	// 2^30 files without any cycle.
	wide := fstest.MapFS{"30.conf": &fstest.MapFile{}}
	for i := range 30 {
		wide[fmt.Sprintf("%d.conf", i)] = &fstest.MapFile{Data: fmt.Appendf(nil, "Include %d.conf\nInclude %d.conf", i+1, i+1)}
	}
	if _, err := Parse(wide, "inline", "Include 0.conf"); err == nil || !strings.Contains(err.Error(), "more than 10000 files") {
		t.Errorf("wide: %v", err)
	}
}

// Input made of many small pieces must not take quadratic time. Linear parsing takes well
// under a second here; the limit leaves room for the race detector and a busy machine.
func TestLargeInput(t *testing.T) {
	t.Parallel()
	const limit = 10 * time.Second
	const n = 100_000
	for name, in := range map[string]string{
		"continuations": "SecRule ARGS \"@rx " + strings.Repeat("a\\\n ", n) + "\" id:1",
		"comments":      "SecAction \"id:1,\\\n" + strings.Repeat("#\\\n", n) + "pass\"",
		"variables":     "SecRule " + strings.Repeat("ARGS|", n) + "ARGS a id:1",
		"selectors":     "SecRule " + strings.Repeat("ARGS:/a/|", n) + "ARGS a id:1",
		"actions":       "SecAction \"" + strings.Repeat("tag:'a',", n) + "id:1\"",
		"escapes":       "SecRule ARGS \"" + strings.Repeat(`\"`, n) + "\" id:1",
		"chain":         "SecAction id:1,chain\n" + strings.Repeat("SecAction chain\n", n/4) + "SecRule ARGS a",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			one[*Rule](t, in)
			if d := time.Since(start); d > limit {
				t.Errorf("took %v", d)
			}
		})
	}
}
