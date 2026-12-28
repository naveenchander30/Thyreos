// Package corazaengine runs OWASP Coraza with the Core Rule Set behind the engine.Engine
// interface. It is the baseline every other engine in this repository is compared with.
package corazaengine

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
	wasilibs "github.com/corazawaf/coraza-wasilibs"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/naveenchander30/thyreos/bench/engine"
	corazafiles "github.com/naveenchander30/thyreos/bench/third_party/coraza"
)

// Profile selects how the rule set is configured.
type Profile string

const (
	// Default is how a site would start: blocking on, paranoia level 1, anomaly threshold 5.
	Default Profile = "default"
	// CRSTest is the setup the Core Rule Set regression tests assume: every paranoia level
	// active, detection only, and the X-CRS-Test marker written to the log.
	CRSTest Profile = "crs-test"
)

// CRSTestSetup is the configuration Coraza's own regression run uses
// (corazawaf/coraza testing/coreruleset, Apache-2.0).
const CRSTestSetup = `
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

// Options configures the baseline.
type Options struct {
	Profile Profile
	// RE2 swaps Coraza's regex, phrase-match and XSS operators for the coraza-wasilibs ones
	// and turns on the literal prefilter: the fastest configuration Coraza offers.
	RE2 bool
	// ErrorLog receives one ModSecurity-style line for every rule match that logs.
	// The regression runner reads rule ids from it. Nil discards them.
	ErrorLog io.Writer
}

var registerRE2 sync.Once

// Engine is Coraza + Core Rule Set.
type Engine struct {
	waf  coraza.WAF
	name string
}

// New loads the rule set. It takes a second or two.
func New(o Options) (*Engine, error) {
	prefilter := "Off"
	name := "coraza-" + string(o.Profile)
	if o.RE2 {
		registerRE2.Do(wasilibs.Register)
		prefilter = "On"
		name += "-re2"
	}
	cfg := coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(corazafiles.RecommendedConf)
	switch o.Profile {
	case Default, "":
		cfg = cfg.WithDirectives("SecRuleEngine On")
	case CRSTest:
		cfg = cfg.WithDirectives(CRSTestSetup)
	default:
		return nil, fmt.Errorf("unknown profile %q", o.Profile)
	}
	cfg = cfg.
		WithDirectives("SecAuditEngine Off\nSecRxPreFilter " + prefilter).
		WithDirectives("Include @crs-setup.conf.example").
		WithDirectives("Include @owasp_crs/*.conf")
	var mu sync.Mutex
	cfg = cfg.WithErrorCallback(func(m types.MatchedRule) {
		if o.ErrorLog == nil {
			return
		}
		mu.Lock()
		_, _ = io.WriteString(o.ErrorLog, m.ErrorLog()+"\n")
		mu.Unlock()
	})
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{waf: waf, name: name}, nil
}

func (e *Engine) Name() string { return e.name }

// WAF exposes the underlying Coraza instance, for running it as Go middleware.
func (e *Engine) WAF() coraza.WAF { return e.waf }

// Inspect runs the request phases the way Coraza's own HTTP middleware does.
func (e *Engine) Inspect(r *engine.Request) engine.Verdict {
	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	client := r.ClientIP
	if h, _, err := net.SplitHostPort(client); err == nil {
		client = h
	}
	tx.ProcessConnection(strings.Trim(client, "[]"), 0, "", 0)
	tx.ProcessURI(r.URI, r.Method, proto)
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	for _, h := range r.Headers {
		tx.AddRequestHeader(h.Name, h.Value)
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && tx.IsRequestBodyAccessible() && len(r.Body) > 0 {
		it, _, _ = tx.WriteRequestBody(r.Body)
	}
	if it == nil {
		it, _ = tx.ProcessRequestBody()
	}
	v := engine.Verdict{}
	if it != nil {
		v.Status = it.Status
		if v.Status == 0 {
			v.Status = 403
		}
	}
	for _, m := range tx.MatchedRules() {
		if msg := m.Message(); msg != "" {
			v.Matches = append(v.Matches, engine.Match{RuleID: m.Rule().ID(), Message: msg})
		}
	}
	return v
}
