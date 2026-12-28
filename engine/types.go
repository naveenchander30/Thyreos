// Package engine evaluates a compiled rule set against HTTP transactions.
package engine

import "github.com/naveenchander30/thyreos/internal/httpmsg"

type (
	Header   = httpmsg.Header
	Request  = httpmsg.Request
	Response = httpmsg.Response
)

// Mode is what the engine does with its findings.
type Mode string

const (
	Block  Mode = "block"
	Detect Mode = "detect" // evaluate and report, never interrupt
	Off    Mode = "off"
)

// Inspector is what a server needs from an engine. *Engine implements it; tests can use a
// fake. Safe for concurrent use.
type Inspector interface {
	// Begin runs the request phases. The transaction is never nil and must be closed.
	Begin(*Request) (Transaction, Decision)
}

// Transaction is one request and its response. Not safe for concurrent use.
type Transaction interface {
	// InspectResponse runs the response phases. The decision describes the response only.
	InspectResponse(*Response) Decision
	Close()
}

// Decision is the verdict together with everything needed to explain it.
type Decision struct {
	Action    Action  `json:"action"`
	Status    int     `json:"status,omitempty"`  // HTTP status to answer with when blocking
	RuleID    int     `json:"rule_id,omitempty"` // the rule that interrupted
	Reason    string  `json:"reason,omitempty"`
	Score     int     `json:"score"`     // anomaly score the matches added up to
	Threshold int     `json:"threshold"` // score from which the engine blocks
	Matches   []Match `json:"matches,omitempty"`
	Work      Work    `json:"work"`
}

type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
)

// Match is one rule that fired and is meant to be logged.
type Match struct {
	RuleID        int      `json:"rule_id"`
	Message       string   `json:"message"`
	Severity      string   `json:"severity,omitempty"`
	ParanoiaLevel int      `json:"paranoia_level,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	Field         string   `json:"field"`            // e.g. "ARGS:q", "REQUEST_HEADERS:user-agent"
	Origin        string   `json:"origin,omitempty"` // query, form, json, graphql, ...
	Value         string   `json:"value"`            // what matched, after transformations, cut to 200 bytes
	Transforms    []string `json:"transforms,omitempty"`
	ScoreAdded    int      `json:"score_added"`

	// Data is the rule's own log text. It repeats matched values, so it is left out of
	// JSON: a log that masks Value must not leak it here.
	Data string `json:"-"`
}

// Work is what the inspection cost, in deterministic units (roughly bytes looked at), so that
// the same request always hits the limit at the same point.
type Work struct {
	Used     int64 `json:"used"`
	Limit    int64 `json:"limit"` // 0: unlimited
	Exceeded bool  `json:"exceeded"`
}
