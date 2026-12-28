package seclang

import (
	"errors"
	"testing"
	"testing/fstest"
)

// FuzzParse checks that no text makes the parser panic and that what it accepts keeps the
// promises of the syntax tree.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		recommended(f), crsTestSetup,
		`SecRule ARGS:/a|b/|!ARGS:'x|y'|&TX:z|XML:/* "!@rx \"\\" "id:'1',phase:2,msg:'a\'b, c',chain"` + "\nSecRule ARGS x t:none",
		"SecDefaultAction \"phase:1,deny,t:trim\"\nSecAction \"id:1,phase:1,block,setvar:'!tx.a',ctl:ruleRemoveTargetById=1-2;ARGS:/x,/\"",
		"SecRule ARGS \"@pm a\\\n  b\\\n#c\" \\\n # d\n  \"id:3\"",
		"SecRuleUpdateTargetById 1 2-3 \"!ARGS:a\"\nSecMarker 'x'\nInclude *.conf\nInclude a.conf",
	} {
		f.Add(s)
	}
	fsys := fstest.MapFS{
		"a.conf": {Data: []byte("SecMarker a\n")},
		"b.conf": {Data: []byte("Include *.conf\n")},
	}
	f.Fuzz(func(t *testing.T, text string) {
		file, err := Parse(fsys, "fuzz", text)
		if err != nil {
			if e := (*Error)(nil); !errors.As(err, &e) || e.Line < 1 || e.File == "" {
				t.Fatalf("no position: %v", err)
			}
			return
		}
		ids := map[int]bool{}
		for _, i := range file.Items {
			if p := i.Position(); p.Line < 1 || p.File == "" {
				t.Fatalf("no position: %+v", i)
			}
			first, ok := i.(*Rule)
			if !ok {
				continue
			}
			if first.ID <= 0 {
				t.Fatalf("no id: %+v", first)
			}
			for r := first; r != nil; r = r.Chain {
				if r.ID != 0 && ids[r.ID] {
					t.Fatalf("duplicate id %d", r.ID)
				}
				ids[r.ID] = true
				if r.Phase != first.Phase || r.Phase < 1 || r.Phase > 5 || r.Severity < -1 || r.Severity > 7 {
					t.Fatalf("out of range: %+v", r)
				}
				if r.Unconditional != (len(r.Variables) == 0) || r.Unconditional != (r.Operator.Name == "") {
					t.Fatalf("targets and operator do not agree: %+v", r)
				}
				if r != first && (r.Disposition != Pass || r.SkipAfter != "") {
					t.Fatalf("link with a flow action: %+v", r)
				}
				for _, tr := range r.Transforms {
					if tr == "none" || tr == "" {
						t.Fatalf("unresolved transformation: %q", r.Transforms)
					}
				}
				for _, c := range r.Ctls {
					if c.Target == "" {
						continue
					}
					if _, err := ParseVariables(c.Target); err != nil {
						t.Fatalf("ctl target %q: %v", c.Target, err)
					}
				}
			}
		}
	})
}
