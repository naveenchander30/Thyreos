// Package fakeengine is a stand-in for the rule engine in tests of everything around it.
//
// It blocks a request whose URI, headers or body contain "attack" and a response whose body
// contains "leak", and panics on "enginepanic".
package fakeengine

import (
	"strings"
	"sync/atomic"

	"github.com/naveenchander30/thyreos/engine"
)

// Engine implements engine.Inspector.
type Engine struct {
	Opened      atomic.Int64
	Closed      atomic.Int64
	DoubleClose atomic.Int64
	Last        atomic.Pointer[engine.Request]
	LastResp    atomic.Pointer[engine.Response]
	Exceeded    bool // report the work limit as exceeded
	ClosePanics bool
}

type transaction struct {
	e      *Engine
	closed atomic.Bool
}

// Begin implements engine.Inspector.
func (e *Engine) Begin(r *engine.Request) (engine.Transaction, engine.Decision) {
	e.Last.Store(r)
	fields := []engine.Header{{Name: "REQUEST_URI", Value: r.URI}, {Name: "REQUEST_BODY", Value: string(r.Body)}}
	for _, h := range r.Headers {
		fields = append(fields, engine.Header{Name: "REQUEST_HEADERS:" + strings.ToLower(h.Name), Value: h.Value})
	}
	d := engine.Decision{Action: engine.ActionAllow, Threshold: 5, Work: engine.Work{Used: int64(len(r.Body) + len(r.URI)), Exceeded: e.Exceeded}}
	for _, f := range fields {
		if strings.Contains(f.Value, "enginepanic") {
			panic("fake engine panic")
		}
		if strings.Contains(f.Value, "attack") {
			d = blocked(d, 942100, 949110, f)
		}
	}
	e.Opened.Add(1)
	return &transaction{e: e}, d
}

// InspectResponse implements engine.Transaction.
func (t *transaction) InspectResponse(r *engine.Response) engine.Decision {
	t.e.LastResp.Store(r)
	body := string(r.Body)
	if strings.Contains(body, "enginepanic") {
		panic("fake engine panic")
	}
	d := engine.Decision{Action: engine.ActionAllow, Threshold: 4}
	if strings.Contains(body, "leak") {
		d = blocked(d, 951100, 959100, engine.Header{Name: "RESPONSE_BODY", Value: body})
	}
	return d
}

// Close implements engine.Transaction and counts calls.
func (t *transaction) Close() {
	if t.closed.Swap(true) {
		t.e.DoubleClose.Add(1)
		return
	}
	t.e.Closed.Add(1)
	if t.e.ClosePanics {
		panic("fake close panic")
	}
}

func blocked(d engine.Decision, rule, by int, f engine.Header) engine.Decision {
	d.Action, d.Status, d.RuleID, d.Score = engine.ActionBlock, 403, by, 5
	d.Reason = "Anomaly score exceeded"
	d.Matches = append(d.Matches, engine.Match{
		RuleID: rule, Message: "Attack detected", Severity: "CRITICAL", ParanoiaLevel: 1,
		Field: f.Name, Value: f.Value[:min(len(f.Value), 200)], ScoreAdded: 5,
	})
	return d
}
