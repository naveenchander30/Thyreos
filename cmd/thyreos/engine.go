package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/apiaware"
	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/internal/server"
)

// buildEngine compiles the rules cfg describes. serve calls it again on SIGHUP.
func buildEngine(cfg Config) (engine.Inspector, error) {
	opts := engine.CRSOptions{
		ParanoiaLevel: cfg.ParanoiaLevel, DetectionParanoiaLevel: cfg.DetectionParanoiaLevel,
		InboundThreshold: cfg.InboundThreshold, OutboundThreshold: cfg.OutboundThreshold,
		Before: include(cfg.Rules.BeforeCRS), After: include(cfg.Rules.AfterCRS),
	}
	for _, id := range cfg.DisabledRules {
		opts.After += fmt.Sprintf("SecRuleRemoveById %d\n", id)
	}
	rules, err := engine.CRS(opts)
	if err != nil {
		return nil, err
	}
	ec := engine.Config{
		Rules: rules, Files: ruleFiles{}, Mode: cfg.Mode,
		WorkLimit: cfg.WorkLimit, AllowOverLimit: cfg.WorkLimitAction == server.PolicyAllow,
	}
	if cfg.OpenAPI.File != "" && cfg.OpenAPI.Action != FindingOff {
		text, err := os.ReadFile(cfg.OpenAPI.File)
		if err != nil {
			return nil, err
		}
		spec, err := apiaware.LoadOpenAPI(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.OpenAPI.File, err)
		}
		ec.Inspect = append(ec.Inspect, func(r *engine.Request, p *fields.Parsed) []engine.Finding {
			return findings(spec.Validate(r, p), cfg.OpenAPI.Action)
		})
	}
	if g := cfg.GraphQL; g.Mode != FindingOff {
		o := apiaware.GraphQLOptions{Paths: g.Paths, MaxDepth: orNone(g.MaxDepth), MaxAliases: orNone(g.MaxAliases),
			MaxFields: orNone(g.MaxFields), ReportIntrospection: !g.AllowIntrospection}
		ec.Inspect = append(ec.Inspect, func(_ *engine.Request, p *fields.Parsed) []engine.Finding {
			return findings(apiaware.Rewrite(p, p.Filename, o), g.Mode)
		})
	}
	if l := cfg.learned; l != nil {
		ec.Observe = func(r *engine.Request, p *fields.Parsed, d engine.Decision) {
			found := d.Action == engine.ActionBlock || d.RuleID != 0 || d.Work.Exceeded
			l.learner.Observe(r.Method, p.Filename, p, !found)
		}
	}
	return engine.New(ec)
}

// orNone: in the configuration 0 means no limit, for apiaware it means the default.
func orNone(limit int) int {
	if limit == 0 {
		return -1
	}
	return limit
}

// findingRules gives every kind of finding a rule id, so that it looks and is logged like a
// match, and a score: 5 is a critical match in the Core Rule Set, 2 a notice.
var findingRules = map[string]struct{ id, score int }{
	apiaware.KindGraphQLAmbiguous:     {9600001, 5},
	apiaware.KindGraphQLSyntax:        {9600002, 5},
	apiaware.KindGraphQLPath:          {9600003, 2},
	apiaware.KindGraphQLLimit:         {9600004, 5},
	apiaware.KindGraphQLDepth:         {9600005, 5},
	apiaware.KindGraphQLAliases:       {9600006, 5},
	apiaware.KindGraphQLFields:        {9600007, 5},
	apiaware.KindGraphQLBatch:         {9600008, 5},
	apiaware.KindGraphQLDirectives:    {9600009, 5},
	apiaware.KindGraphQLCycle:         {9600010, 5},
	apiaware.KindGraphQLIntrospection: {9600011, 5}, // only reported if it is not allowed

	apiaware.KindOpenAPIPath:        {9610001, 5},
	apiaware.KindOpenAPIMethod:      {9610002, 5},
	apiaware.KindOpenAPIParameter:   {9610003, 5},
	apiaware.KindOpenAPIUnknown:     {9610004, 2},
	apiaware.KindOpenAPIContentType: {9610005, 5},
	apiaware.KindOpenAPIBody:        {9610006, 5},
	apiaware.KindOpenAPIDuplicate:   {9610007, 5},
	apiaware.KindOpenAPILimit:       {9610008, 5},
}

func findings(fs []apiaware.Finding, action FindingAction) []engine.Finding {
	out := make([]engine.Finding, len(fs))
	for i, f := range fs {
		r := findingRules[f.Kind]
		out[i] = engine.Finding{RuleID: r.id, Message: f.Kind + ": " + f.Message, Field: f.Field}
		if action == FindingScore {
			out[i].Score = r.score
		}
	}
	return out
}

// ruleFiles is what Include and @pmFromFile see: the embedded Core Rule Set, and below "local/"
// the disk.
type ruleFiles struct{}

const local = "local"

func include(files []string) string {
	var sb strings.Builder
	for _, f := range files {
		fmt.Fprintf(&sb, "Include \"%s\"\n", local+filepath.ToSlash(f))
	}
	return sb.String()
}

func (ruleFiles) Open(name string) (fs.File, error) {
	if rest, ok := strings.CutPrefix(name, local+"/"); ok {
		return os.DirFS("/").Open(rest)
	}
	return engine.CRSFiles.Open(name)
}

func (ruleFiles) ReadDir(name string) ([]fs.DirEntry, error) {
	if rest, ok := strings.CutPrefix(name, local+"/"); ok {
		return fs.ReadDir(os.DirFS("/"), rest)
	}
	return fs.ReadDir(engine.CRSFiles, name)
}
