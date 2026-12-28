// Package engine is the seam between the benchmark harness and a WAF engine.
//
// Everything in bench/ (the decision service, the CPU benchmark, the probes and the
// regression run) talks to an Engine. Coraza is the baseline implementation; the thyreos
// engine becomes the second one, so both are always measured by the same code.
package engine

// Header is one request header line.
type Header struct{ Name, Value string }

// Request is an HTTP request as the engine should judge it.
type Request struct {
	Method   string
	URI      string // request target: path plus optional ?query
	Proto    string // for example HTTP/1.1; empty means HTTP/1.1
	Host     string
	ClientIP string
	Headers  []Header // every header except Host
	Body     []byte
}

// Match is one rule that fired.
type Match struct {
	RuleID  int
	Message string
}

// Verdict is the engine's answer for one request.
type Verdict struct {
	Status  int // 0: let the request through. Otherwise the HTTP status to answer with.
	Matches []Match
}

// Engine inspects requests. Implementations must be safe for concurrent use.
type Engine interface {
	Name() string
	Inspect(*Request) Verdict
}
