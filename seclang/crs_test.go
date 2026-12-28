package seclang

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"

	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// recommended is the configuration bench runs in front of the Core Rule Set.
func recommended(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile("../bench/third_party/coraza/coraza.conf-recommended")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const crsIncludes = "\nInclude @crs-setup.conf.example\nInclude @owasp_crs/*.conf\n"

// crsTestSetup is the setup of the CRS regression run (corazawaf/coraza, Apache-2.0), as in
// bench/engine/corazaengine.
const crsTestSetup = `
SecResponseBodyMimeType text/plain

SecAction "id:900005,\
  phase:1,\
  nolog,\
  pass,\
  ctl:ruleEngine=DetectionOnly,\
  ctl:ruleRemoveById=910000,\
  setvar:tx.blocking_paranoia_level=4,\
  setvar:tx.crs_validate_utf8_encoding=1,\
  setvar:tx.arg_name_length=100,\
  setvar:tx.arg_length=400,\
  setvar:tx.total_arg_length=64000,\
  setvar:tx.max_num_args=255,\
  setvar:tx.max_file_size=64100,\
  setvar:tx.combined_file_sizes=65535"

SecRule REQUEST_HEADERS:X-CRS-Test "@rx ^.*$" \
  "id:999999,\
  phase:1,\
  pass,\
  t:none,\
  log,\
  msg:'X-CRS-Test %{MATCHED_VAR}',\
  ctl:ruleRemoveById=1-999999"
`

func parseCRS(t testing.TB, before string) (*File, map[int]*Rule) {
	t.Helper()
	f, err := Parse(crs.FS, "inline", before+crsIncludes)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int]*Rule{}
	for _, i := range f.Items {
		if r, ok := i.(*Rule); ok {
			byID[r.ID] = r
		}
	}
	return f, byID
}

// The counts were taken from the v4.30.0 files with a separate script (join continued lines,
// count words), and the test counts once more with regular expressions.
func TestCRSCounts(t *testing.T) {
	t.Parallel()
	f, byID := parseCRS(t, "")
	got := map[string]int{}
	files := map[string]bool{}
	for _, i := range f.Items {
		files[i.Position().File] = true
		switch x := i.(type) {
		case *Marker:
			got["SecMarker"]++
		case *UpdateTarget:
			got["SecRuleUpdateTargetById"]++
			if len(x.Variables) != 1 || !x.Variables[0].Exclude || x.Variables[0].Collection == "" {
				t.Errorf("%v: %+v", x.Pos, x)
			}
		case *Directive:
			got[x.Name]++
		case *Rule:
			got["id"]++
			for r := x; r != nil; r = r.Chain {
				if r.Unconditional {
					got["SecAction"]++
				} else {
					got["SecRule"]++
				}
				if r != x {
					got["links"]++
				}
				got["setvar"] += len(r.SetVars)
				got["ctl"] += len(r.Ctls)
				got["tag"] += len(r.Tags)
				if r.Capture {
					got["capture"]++
				}
				if r.MultiMatch {
					got["multiMatch"]++
				}
				if r.SkipAfter != "" {
					got["skipAfter"]++
				}
			}
		}
	}
	want := map[string]int{
		"SecRule": 693, "SecAction": 8, "SecMarker": 31, "SecRuleUpdateTargetById": 55,
		"SecComponentSignature": 1, "id": 628, "links": 73, "setvar": 688, "ctl": 12,
		"tag": 3084, "capture": 280, "multiMatch": 8, "skipAfter": 201,
	}
	equal(t, got, want)
	if len(byID) != 628 {
		t.Errorf("%d distinct ids", len(byID))
	}

	names, err := fs.Glob(crs.FS, "@owasp_crs/*.conf")
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for _, n := range append(names, "@crs-setup.conf.example") {
		b, err := fs.ReadFile(crs.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		text.Write(b)
		text.WriteByte('\n')
	}
	active := regexp.MustCompile(`(?m)^[ \t]*#.*$`).ReplaceAllString(text.String(), "")
	for key, expr := range map[string]string{
		"SecRule":                 `(?m)^\s*SecRule `,
		"SecAction":               `(?m)^\s*SecAction `,
		"SecMarker":               `(?m)^\s*SecMarker `,
		"SecRuleUpdateTargetById": `(?m)^\s*SecRuleUpdateTargetById `,
		"id":                      `(?m)[ ",]id:\d+,`,
		"setvar":                  `(?m)[ ",]setvar:`,
		"ctl":                     `(?m)[ ",]ctl:`,
		"tag":                     `(?m)[ ",]tag:`,
	} {
		if n := len(regexp.MustCompile(expr).FindAllString(active, -1)); n != got[key] {
			t.Errorf("%s: the text has %d, the tree %d", key, n, got[key])
		}
	}
}

func TestCRSWithBenchSetup(t *testing.T) {
	t.Parallel()
	_, byID := parseCRS(t, recommended(t)+crsTestSetup)
	// 628 of the CRS, 14 of coraza.conf-recommended, 2 of the test setup.
	if len(byID) != 644 {
		t.Errorf("got %d rules", len(byID))
	}

	r := byID[200010]
	equal(t, r.Chain.Operator, Operator{Name: "rx", Negate: true,
		Arg: `charset\s*=\s*"?(?:utf-8|utf8|us-ascii|iso-8859-1|iso-8859-15|windows-1252)"?\s*(?:;|$)`})
	equal(t, byID[200003].LogData, "MULTIPART_DUPLICATE_PART_HEADER=%{MULTIPART_DUPLICATE_PART_HEADER}, "+
		"MULTIPART_INVALID_QUOTING=%{MULTIPART_INVALID_QUOTING}, "+
		"MULTIPART_FILE_LIMIT_EXCEEDED=%{MULTIPART_FILE_LIMIT_EXCEEDED}")
	if r := byID[200013]; r.Disposition != Deny || r.Status != 400 || !r.Variables[0].Count {
		t.Errorf("200013: %+v", r)
	}
	equal(t, byID[999999].Ctls, []Ctl{{Name: "ruleRemoveById", Value: "1-999999"}})
	equal(t, byID[900005].SetVars[7], SetVar{"TX", "combined_file_sizes", Assign, "65535"})
}

func TestCRSRules(t *testing.T) {
	t.Parallel()
	_, byID := parseCRS(t, "")
	const (
		ver    = "OWASP_CRS/4.30.0"
		sqli   = "@owasp_crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"
		proto  = "@owasp_crs/REQUEST-920-PROTOCOL-ENFORCEMENT.conf"
		rce    = "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf"
		init   = "@owasp_crs/REQUEST-901-INITIALIZATION.conf"
		crit   = "%{tx.critical_anomaly_score}"
		within = "Matched Data: %{TX.0} found within %{MATCHED_VAR_NAME}: %{MATCHED_VAR}"
	)
	for _, want := range []*Rule{
		{
			Pos: Pos{File: sqli}, ID: 942100, Phase: 2,
			Variables: []Variable{
				{Collection: "REQUEST_COOKIES"}, {Collection: "REQUEST_COOKIES_NAMES"},
				{Collection: "REQUEST_HEADERS", Selector: "user-agent"},
				{Collection: "REQUEST_HEADERS", Selector: "referer"},
				{Collection: "ARGS_NAMES"}, {Collection: "ARGS"},
				{Collection: "XML", Selector: "/*"}, {Collection: "XML", Selector: "//@*"}},
			Operator:   Operator{Name: "detectsqli"},
			Transforms: []string{"utf8tounicode", "urldecodeuni", "removenulls"},
			MultiMatch: true, Capture: true,
			Msg:     "SQL Injection Attack Detected via libinjection",
			LogData: within, Severity: 2,
			Tags: []string{"application-multi", "language-multi", "platform-multi", "attack-sqli", "paranoia-level/1",
				"OWASP_CRS", "OWASP_CRS/ATTACK-SQLI", "capec/1000/152/248/66"},
			Ver: ver, Log: true, AuditLog: true, Status: 403,
			SetVars: []SetVar{{"TX", "inbound_anomaly_score_pl1", Add, crit}, {"TX", "sql_injection_score", Add, crit}},
		},
		{
			Pos: Pos{File: proto}, ID: 920450, Phase: 1,
			Variables:  []Variable{{Collection: "REQUEST_HEADERS_NAMES"}},
			Operator:   Operator{Name: "rx", Arg: "^.*$"},
			Transforms: []string{"lowercase"}, Capture: true,
			Msg:     "HTTP header is restricted by policy (%{MATCHED_VAR})",
			LogData: "Restricted header detected: %{MATCHED_VAR}", Severity: 2,
			Tags: []string{"application-multi", "language-multi", "platform-multi", "attack-protocol", "paranoia-level/1",
				"OWASP_CRS", "OWASP_CRS/PROTOCOL-ENFORCEMENT", "capec/1000/210/272"},
			Ver: ver, Log: true, AuditLog: true, Status: 403,
			SetVars: []SetVar{{"TX", "header_name_920450_%{tx.0}", Assign, "/%{tx.0}/"}},
			Chain: &Rule{
				Pos: Pos{File: proto}, Phase: 1, Severity: -1, Log: true, AuditLog: true,
				Variables: []Variable{{Collection: "TX", Regex: true, Selector: "^header_name_920450_"}},
				Operator:  Operator{Name: "within", Arg: "%{tx.restricted_headers_basic}"},
				SetVars:   []SetVar{{"TX", "inbound_anomaly_score_pl1", Add, crit}},
			},
		},
		{
			Pos: Pos{File: rce}, ID: 932240, Phase: 2,
			Variables: []Variable{
				{Collection: "REQUEST_FILENAME"}, {Collection: "REQUEST_COOKIES"}, {Collection: "REQUEST_COOKIES_NAMES"},
				{Collection: "ARGS"}, {Collection: "XML", Selector: "/*"}, {Collection: "XML", Selector: "//@*"}},
			Operator: Operator{Name: "rx", Arg: `(?i)[\-0-9_a-z]+(?:[\s\x0b]*["'][^\s\x0b"',:]+["']|(?:["']["']+|[\[-\]]+|\$+[!#\*\-0-9\?@\x5c_a-\{]+|` +
				"``" + `|[\$<>]\(\))[\s\x0b]*)[\-0-9_a-z]+`},
			Capture: true, Severity: 2,
			Msg:     "Remote Command Execution: Unix Command Injection evasion attempt detected",
			LogData: "Matched Data: %{TX.0} found within %{TX.932240_MATCHED_VAR_NAME}: %{MATCHED_VAR}",
			Tags: []string{"application-multi", "language-shell", "platform-unix", "attack-rce", "paranoia-level/2",
				"OWASP_CRS", "OWASP_CRS/ATTACK-RCE", "capec/1000/152/248/88"},
			Ver: ver, Log: true, AuditLog: true, Status: 403,
			SetVars: []SetVar{{"TX", "932240_matched_var_name", Assign, "%{matched_var_name}"}},
			Chain: &Rule{
				Pos: Pos{File: rce}, Phase: 2, Severity: -1, Log: true, AuditLog: true,
				Variables: []Variable{{Collection: "MATCHED_VARS"}},
				Operator:  Operator{Name: "rx", Negate: true, Arg: `[0-9]\s*\'\s*[0-9]`},
				SetVars:   []SetVar{{"TX", "rce_score", Add, crit}, {"TX", "inbound_anomaly_score_pl2", Add, crit}},
			},
		},
		{
			Pos: Pos{File: init}, ID: 901450, Phase: 1, Severity: -1, Status: 403, Log: true,
			Variables: []Variable{{Collection: "TX", Selector: "sampling_rnd100"}},
			Operator:  Operator{Name: "lt", Negate: true, Arg: "%{tx.sampling_percentage}"},
			Msg:       "Sampling: Disable the rule engine based on sampling_percentage %{TX.sampling_percentage} and random number %{TX.sampling_rnd100}",
			Tags:      []string{"OWASP_CRS"}, Ver: ver,
			Ctls: []Ctl{{Name: "ruleRemoveByTag", Value: "OWASP_CRS"}},
		},
	} {
		got := byID[want.ID]
		if got == nil {
			t.Errorf("rule %d is missing", want.ID)
			continue
		}
		for g, w := got, want; g != nil && w != nil; g, w = g.Chain, w.Chain {
			if g.Line == 0 {
				t.Errorf("rule %d has no line", want.ID)
			}
			w.Line = g.Line
		}
		if got.Chain != nil && want.Chain != nil {
			equal(t, got.Chain, want.Chain)
			got.Chain = want.Chain
		}
		equal(t, got, want)
	}

	if r := byID[901500]; r.Disposition != Deny || r.Status != 500 || r.Phase != 1 {
		t.Errorf("901500: %+v", r)
	}
	if r := byID[942011]; r.SkipAfter != "END-REQUEST-942-APPLICATION-ATTACK-SQLI" || r.Log || r.AuditLog {
		t.Errorf("942011: %+v", r)
	}
}

// Every skipAfter of the CRS must lead to a marker that comes after it.
func TestCRSMarkers(t *testing.T) {
	t.Parallel()
	f, _ := parseCRS(t, "")
	at := map[string]int{}
	for n, i := range f.Items {
		if m, ok := i.(*Marker); ok {
			at[m.Name] = n
		}
	}
	for n, i := range f.Items {
		if r, ok := i.(*Rule); ok && r.SkipAfter != "" && at[r.SkipAfter] <= n {
			t.Errorf("rule %d: no marker %q after it", r.ID, r.SkipAfter)
		}
	}
}

func BenchmarkParseCRS(b *testing.B) {
	for b.Loop() {
		parseCRS(b, "")
	}
}
