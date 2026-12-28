// regress runs the Core Rule Set regression suite (through go-ftw) against a WAF and
// reports how many tests pass, per rule family.
//
// The tests come from the same module version as the rules the baseline loads. For each
// test go-ftw sends the request and then reads the WAF's log to see which rule ids fired,
// so -waf-log must point at the file the WAF under test writes its matches to.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	crstests "github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	"github.com/coreruleset/go-ftw/v2/config"
	"github.com/coreruleset/go-ftw/v2/output"
	"github.com/coreruleset/go-ftw/v2/runner"
	"github.com/coreruleset/go-ftw/v2/test"
	"github.com/rs/zerolog"
)

var families = map[string]string{
	"901": "initialization",
	"911": "method enforcement", "913": "scanner detection", "920": "protocol enforcement",
	"921": "protocol attack", "922": "multipart attack", "930": "local file inclusion",
	"931": "remote file inclusion", "932": "remote code execution", "933": "PHP injection",
	"934": "generic attack", "941": "cross-site scripting", "942": "SQL injection",
	"943": "session fixation", "944": "Java attack", "949": "blocking evaluation",
	"950": "data leakage", "951": "data leakage: SQL", "952": "data leakage: Java",
	"953": "data leakage: PHP", "954": "data leakage: IIS", "955": "web shells",
	"956": "data leakage: Ruby", "959": "blocking evaluation (response)", "980": "correlation",
}

type familyResult struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	Passed int    `json:"passed"`
	Failed int    `json:"failed"`
}

type summary struct {
	Label       string         `json:"label"`
	Target      string         `json:"target"`
	Tests       int            `json:"tests"`
	Passed      int            `json:"passed"`
	Failed      int            `json:"failed"`
	Ignored     int            `json:"ignored"`
	Skipped     int            `json:"skipped"`
	Seconds     float64        `json:"seconds"`
	Families    []familyResult `json:"families"`
	FailedTests []string       `json:"failed_tests"`
	Failures    []failure      `json:"failures"`
	Slowest     []slowTest     `json:"slowest_tests"`
}

// failure says what a failed test wanted and which rule ids the WAF actually logged.
type failure struct {
	Test         string `json:"test"`
	ExpectIDs    []uint `json:"expect_ids,omitempty"`
	NoExpectIDs  []uint `json:"no_expect_ids,omitempty"`
	ExpectStatus int    `json:"expect_status,omitempty"`
	Triggered    []uint `json:"triggered"`
}

type slowTest struct {
	Test    string  `json:"test"`
	Seconds float64 `json:"seconds"`
}

func main() {
	target := flag.String("target", "127.0.0.1:18090", "host:port the tests are sent to")
	wafLog := flag.String("waf-log", "", "the log file the WAF under test writes rule matches to")
	overrides := flag.String("overrides", "", "go-ftw platform overrides file (expected deviations of this engine)")
	include := flag.String("include", "", "only run tests whose id matches this regular expression, e.g. ^942")
	exclude := flag.String("exclude", "", "skip tests whose id matches this regular expression")
	label := flag.String("label", "", "name of this run, stored in the summary")
	out := flag.String("out", "", "write the summary as JSON to this file")
	verbose := flag.Bool("v", false, "print, for every failed test, the rule ids it wanted and the ones that fired")
	readTimeout := flag.Duration("read-timeout", 30*time.Second, "how long to wait for a response; one that takes longer aborts the run")
	flag.Parse()
	if *wafLog == "" {
		log.Fatal("-waf-log is required")
	}
	host, portStr, err := net.SplitHostPort(*target)
	if err != nil {
		log.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)

	var tests []*test.FTWTest
	retryable := map[string]bool{}
	wanted := map[string]*failure{}
	err = fs.WalkDir(crstests.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		data, err := fs.ReadFile(crstests.FS, path)
		if err != nil {
			return err
		}
		t, err := test.GetTestFromYaml(data, path)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		// go-ftw aborts the whole run when a test marked retry_once fails twice. Take the
		// flag off and do the retry ourselves below, so such a test is counted as failed.
		for i := range t.Tests {
			id := t.Tests[i].IdString()
			w := &failure{Test: id, Triggered: []uint{}}
			wanted[id] = w
			for j := range t.Tests[i].Stages {
				o := &t.Tests[i].Stages[j].Output
				w.ExpectIDs = append(w.ExpectIDs, o.Log.ExpectIds...)
				w.NoExpectIDs = append(w.NoExpectIDs, o.Log.NoExpectIds...)
				if o.Status != 0 {
					w.ExpectStatus = o.Status
				}
				if o.RetryOnce != nil && *o.RetryOnce {
					o.RetryOnce = nil
					retryable[t.Tests[i].IdString()] = true
				}
			}
		}
		tests = append(tests, t)
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}

	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	cfg := config.NewDefaultConfig()
	cfg.LogFile = *wafLog
	cfg.TestOverride.Overrides.DestAddr = &host
	cfg.TestOverride.Overrides.Port = &port
	rc := config.NewRunnerConfiguration(cfg)
	rc.ReadTimeout = *readTimeout
	if *include != "" {
		rc.Include = regexp.MustCompile(*include)
	}
	if *exclude != "" {
		rc.Exclude = regexp.MustCompile(*exclude)
	}
	if *overrides != "" {
		if err := rc.LoadPlatformOverrides(*overrides); err != nil {
			log.Fatal(err)
		}
	}
	start := time.Now()
	res, err := runner.Run(rc, tests, output.NewOutput("quiet", os.Stderr))
	if err != nil {
		log.Fatal(err)
	}
	st := res.Stats

	// Second chance for failed tests that asked for one.
	var again []string
	for _, id := range st.Failed {
		if retryable[id] {
			again = append(again, regexp.QuoteMeta(id))
		}
	}
	if len(again) > 0 {
		rc.Include = regexp.MustCompile("^(" + strings.Join(again, "|") + ")$")
		second, err := runner.Run(rc, tests, output.NewOutput("quiet", os.Stderr))
		if err != nil {
			log.Fatal(err)
		}
		recovered := map[string]bool{}
		for _, id := range second.Stats.Success {
			recovered[id] = true
		}
		var stillFailed []string
		for _, id := range st.Failed {
			if recovered[id] {
				st.Success = append(st.Success, id)
			} else {
				stillFailed = append(stillFailed, id)
			}
		}
		st.Failed = stillFailed
	}

	s := summary{Label: *label, Target: *target, Passed: len(st.Success) + len(st.ForcedPass), Failed: len(st.Failed) + len(st.ForcedFail),
		Ignored: len(st.Ignored), Skipped: len(st.Skipped), Seconds: time.Since(start).Seconds()}
	s.Tests = s.Passed + s.Failed
	s.FailedTests = append(append([]string{}, st.Failed...), st.ForcedFail...)
	sort.Strings(s.FailedTests)
	for _, id := range s.FailedTests {
		f := wanted[id]
		if f == nil {
			f = &failure{Test: id, Triggered: []uint{}}
		}
		seen := map[uint]bool{}
		for _, stage := range st.TriggeredRules[id] {
			for _, rule := range stage {
				if !seen[rule] && rule != 999999 {
					seen[rule] = true
					f.Triggered = append(f.Triggered, rule)
				}
			}
		}
		s.Failures = append(s.Failures, *f)
	}
	byFamily := map[string]*familyResult{}
	count := func(ids []string, failed bool) {
		for _, id := range ids {
			fam := id
			if len(id) >= 3 {
				fam = id[:3]
			}
			f := byFamily[fam]
			if f == nil {
				f = &familyResult{Family: fam, Name: families[fam]}
				byFamily[fam] = f
			}
			if failed {
				f.Failed++
			} else {
				f.Passed++
			}
		}
	}
	count(st.Success, false)
	count(st.ForcedPass, false)
	count(st.Failed, true)
	count(st.ForcedFail, true)
	for _, f := range byFamily {
		s.Families = append(s.Families, *f)
	}
	sort.Slice(s.Families, func(i, j int) bool { return s.Families[i].Family < s.Families[j].Family })

	for id, d := range st.RunTime {
		s.Slowest = append(s.Slowest, slowTest{id, d.Seconds()})
	}
	sort.Slice(s.Slowest, func(i, j int) bool { return s.Slowest[i].Seconds > s.Slowest[j].Seconds })
	if len(s.Slowest) > 5 {
		s.Slowest = s.Slowest[:5]
	}

	fmt.Printf("%s: %d of %d regression tests pass (%d fail, %d ignored, %d skipped) in %.0fs\n", *label, s.Passed, s.Tests, s.Failed, s.Ignored, s.Skipped, s.Seconds)
	fmt.Printf("  %-6s %-32s %7s %7s\n", "family", "", "passed", "failed")
	for _, f := range s.Families {
		fmt.Printf("  %-6s %-32s %7d %7d\n", f.Family, f.Name, f.Passed, f.Failed)
	}
	if *verbose {
		for _, f := range s.Failures {
			fmt.Printf("  FAIL %-12s want %v, must not see %v, status %d; got %v\n", f.Test, f.ExpectIDs, f.NoExpectIDs, f.ExpectStatus, f.Triggered)
		}
	}
	for _, t := range s.Slowest {
		fmt.Printf("  slowest: %-12s %.2fs\n", t.Test, t.Seconds)
	}
	if *out != "" {
		data, _ := json.MarshalIndent(s, "", "  ")
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}
