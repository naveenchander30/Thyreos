package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/server"
)

// Config is the configuration file. Relative paths in it are relative to the file.
type Config struct {
	Listen      string `yaml:"listen"`
	AdminListen string `yaml:"admin_listen"` // empty: no admin address

	Mode                   engine.Mode `yaml:"mode"`
	ParanoiaLevel          int         `yaml:"paranoia_level"`
	DetectionParanoiaLevel int         `yaml:"detection_paranoia_level"` // default: paranoia_level
	InboundThreshold       int         `yaml:"inbound_threshold"`
	OutboundThreshold      int         `yaml:"outbound_threshold"`
	Rules                  Rules       `yaml:"rules"`
	DisabledRules          []int       `yaml:"disabled_rules"`

	WorkLimit       int64         `yaml:"work_limit"` // engine.Work units per transaction, 0: unlimited
	WorkLimitAction server.Policy `yaml:"work_limit_action"`

	MaxBody         int64         `yaml:"max_body"` // bytes
	BodyLimitAction server.Policy `yaml:"body_limit_action"`
	OnError         server.Policy `yaml:"on_error"`

	Transactions Transactions `yaml:"transactions"`
	GraphQL      GraphQL      `yaml:"graphql"`
	OpenAPI      OpenAPI      `yaml:"openapi"`
	Learn        Learn        `yaml:"learn"`
	Log          Log          `yaml:"log"`

	learned *learning // outlives reloads; nil when learning is off
}

// Rules lists rule files (SecLang) that are loaded around the Core Rule Set.
type Rules struct {
	BeforeCRS []string `yaml:"before_crs"`
	AfterCRS  []string `yaml:"after_crs"`
}

// Transactions limits the requests that wait for their response.
type Transactions struct {
	TTL      time.Duration `yaml:"ttl"`
	Max      int           `yaml:"max"`
	MaxBytes int64         `yaml:"max_bytes"`
}

// FindingAction says what the findings of an API check do.
type FindingAction string

// The finding actions.
const (
	FindingOff    FindingAction = "off"
	FindingDetect FindingAction = "detect" // report only
	FindingScore  FindingAction = "score"  // add to the anomaly score
)

// GraphQL configures the inspection of GraphQL requests. A limit of 0 means no limit.
type GraphQL struct {
	Mode               FindingAction `yaml:"mode"`
	Paths              []string      `yaml:"paths"`
	MaxDepth           int           `yaml:"max_depth"`
	MaxAliases         int           `yaml:"max_aliases"`
	MaxFields          int           `yaml:"max_fields"`
	AllowIntrospection bool          `yaml:"allow_introspection"`
}

// OpenAPI validates requests against an API description.
type OpenAPI struct {
	File   string        `yaml:"file"`
	Action FindingAction `yaml:"action"`
}

// Learn records endpoint profiles.
type Learn struct {
	Enabled bool   `yaml:"enabled"`
	File    string `yaml:"file"`
}

// Log configures the decision log.
type Log struct {
	Decisions server.LogMode `yaml:"decisions"`
	File      string         `yaml:"file"` // empty: standard output
	Redact    bool           `yaml:"redact"`
}

func defaultConfig() Config {
	return Config{
		Listen: "127.0.0.1:9500", AdminListen: "127.0.0.1:9501",
		Mode: engine.Block, ParanoiaLevel: 1, InboundThreshold: 5, OutboundThreshold: 4,
		WorkLimit: engine.DefaultWorkLimit, WorkLimitAction: server.PolicyBlock,
		MaxBody: 1 << 20, BodyLimitAction: server.PolicyBlock, OnError: server.PolicyBlock,
		Transactions: Transactions{TTL: time.Minute, Max: 10_000, MaxBytes: 256 << 20},
		GraphQL:      GraphQL{Mode: FindingDetect, Paths: []string{"/graphql", "/api/graphql", "/query"}, MaxDepth: 15, MaxAliases: 30, MaxFields: 500, AllowIntrospection: true},
		OpenAPI:      OpenAPI{Action: FindingDetect},
		Log:          Log{Decisions: server.LogBlocked},
	}
}

// loadConfig reads file over the defaults; an empty name means only the defaults. The result
// is complete but not validated, because flags may still change it.
func loadConfig(file string) (Config, error) {
	cfg := defaultConfig()
	if file == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return cfg, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("%s: %w", file, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return cfg, fmt.Errorf("%s: only one YAML document is allowed", file)
	}
	dir, err := filepath.Abs(filepath.Dir(file))
	if err != nil {
		return cfg, err
	}
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	for i := range cfg.Rules.BeforeCRS {
		abs(&cfg.Rules.BeforeCRS[i])
	}
	for i := range cfg.Rules.AfterCRS {
		abs(&cfg.Rules.AfterCRS[i])
	}
	abs(&cfg.OpenAPI.File)
	abs(&cfg.Learn.File)
	abs(&cfg.Log.File)
	return cfg, nil
}

// validate completes the configuration and reports everything that is wrong with it.
func (c *Config) validate() error {
	var errs []error
	bad := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	oneOf := func(key, v string, allowed ...string) {
		for _, a := range allowed {
			if v == a {
				return
			}
		}
		errs = append(errs, fmt.Errorf("%s: %q is not one of %v", key, v, allowed))
	}
	if c.DetectionParanoiaLevel == 0 {
		c.DetectionParanoiaLevel = c.ParanoiaLevel
	}

	_, _, err := net.SplitHostPort(c.Listen)
	bad(err == nil, "listen: %v", err)
	if c.AdminListen != "" {
		_, _, err := net.SplitHostPort(c.AdminListen)
		bad(err == nil, "admin_listen: %v", err)
	}
	oneOf("mode", string(c.Mode), string(engine.Block), string(engine.Detect), string(engine.Off))
	bad(c.ParanoiaLevel >= 1 && c.ParanoiaLevel <= 4, "paranoia_level: %d is not 1 to 4", c.ParanoiaLevel)
	bad(c.DetectionParanoiaLevel >= c.ParanoiaLevel && c.DetectionParanoiaLevel <= 4,
		"detection_paranoia_level: %d is not between paranoia_level (%d) and 4", c.DetectionParanoiaLevel, c.ParanoiaLevel)
	bad(c.InboundThreshold > 0, "inbound_threshold: must be positive")
	bad(c.OutboundThreshold > 0, "outbound_threshold: must be positive")
	for _, id := range c.DisabledRules {
		bad(id > 0, "disabled_rules: %d is not a rule id", id)
	}
	bad(c.WorkLimit >= 0, "work_limit: must not be negative")
	oneOf("work_limit_action", string(c.WorkLimitAction), "block", "allow")
	bad(c.MaxBody > 0 && c.MaxBody <= 1<<30, "max_body: must be between 1 and %d bytes", 1<<30)
	oneOf("body_limit_action", string(c.BodyLimitAction), "block", "partial")
	oneOf("on_error", string(c.OnError), "block", "allow")
	bad(c.Transactions.TTL > 0, "transactions.ttl: must be positive")
	bad(c.Transactions.Max > 0, "transactions.max: must be positive")
	bad(c.Transactions.MaxBytes > 0, "transactions.max_bytes: must be positive")
	oneOf("graphql.mode", string(c.GraphQL.Mode), "off", "detect", "score")
	bad(c.GraphQL.MaxDepth >= 0 && c.GraphQL.MaxAliases >= 0 && c.GraphQL.MaxFields >= 0, "graphql: limits must not be negative")
	for _, p := range c.GraphQL.Paths {
		bad(strings.HasPrefix(p, "/"), "graphql.paths: %q does not begin with /", p)
	}
	oneOf("openapi.action", string(c.OpenAPI.Action), "off", "detect", "score")
	bad(!c.Learn.Enabled || c.Learn.File != "", "learn.file: required when learning is enabled")
	oneOf("log.decisions", string(c.Log.Decisions), "all", "blocked", "matched", "none")

	files := append(append([]string{}, c.Rules.BeforeCRS...), c.Rules.AfterCRS...)
	if c.OpenAPI.File != "" {
		files = append(files, c.OpenAPI.File)
	}
	for _, f := range files {
		info, err := os.Stat(f)
		bad(err == nil, "%v", err)
		bad(err != nil || !info.IsDir(), "%s is a directory", f)
	}
	return errors.Join(errs...)
}

// fixed returns the settings that a reload cannot change, as opposed to the engine's.
func (c Config) fixed() any {
	return struct {
		listen, admin string
		maxBody       int64
		body, err     server.Policy
		tx            Transactions
		log           Log
		learn         Learn
	}{c.Listen, c.AdminListen, c.MaxBody, c.BodyLimitAction, c.OnError, c.Transactions, c.Log, c.Learn}
}
