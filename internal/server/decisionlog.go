package server

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/naveenchander30/thyreos/engine"
)

// LogMode selects the decisions that are logged.
type LogMode string

// The log modes.
const (
	LogAll     LogMode = "all"
	LogBlocked LogMode = "blocked"
	LogMatched LogMode = "matched" // at least one rule fired, or blocked
	LogNone    LogMode = "none"
)

const (
	logQueue      = 4096
	logFlushGrace = 2 * time.Second
)

// requestInfo is what the log says about a request. It has no query string and no header
// values: those carry secrets.
type requestInfo struct {
	Client string `json:"client,omitempty"`
	Method string `json:"method,omitempty"`
	Host   string `json:"host,omitempty"`
	Path   string `json:"path,omitempty"`
}

func infoOf(r *engine.Request) requestInfo {
	i := requestInfo{Client: cut(r.RemoteAddr, 64), Method: cut(r.Method, 64)}
	path, _, _ := strings.Cut(r.URI, "?")
	i.Path = cut(path, 2048)
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, "Host") {
			i.Host = cut(h.Value, 255)
			break
		}
	}
	return i
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.Clone(s[:n]) // do not keep the long string alive
}

type logEntry struct {
	Time  time.Time `json:"time"`
	ID    string    `json:"request_id"`
	Phase string    `json:"phase"`
	requestInfo
	ResponseStatus int             `json:"response_status,omitempty"`
	Error          string          `json:"error,omitempty"`
	Decision       engine.Decision `json:"decision"`
}

// decisionLog writes JSON lines from one goroutine. A slow output costs log lines (counted),
// never request time.
type decisionLog struct {
	mode    LogMode
	redact  bool
	metrics *metrics

	mu     sync.RWMutex // guards closed against concurrent sends
	closed bool
	lines  chan []byte
	done   chan struct{}
}

func newDecisionLog(w io.Writer, mode LogMode, redact bool, m *metrics) *decisionLog {
	l := &decisionLog{mode: mode, redact: redact, metrics: m, lines: make(chan []byte, logQueue), done: make(chan struct{})}
	go func() {
		defer close(l.done)
		for line := range l.lines {
			if _, err := w.Write(line); err != nil {
				m.logDropped.Add(1)
			}
		}
	}()
	return l
}

func (l *decisionLog) write(e logEntry) {
	blocked := e.Decision.Action == engine.ActionBlock
	switch {
	case e.Error != "" && l.mode != LogNone:
	case l.mode == LogAll:
	case l.mode == LogBlocked && blocked:
	case l.mode == LogMatched && (blocked || len(e.Decision.Matches) > 0):
	default:
		return
	}
	e.Decision.Matches = l.clean(e.Decision.Matches)
	line, err := json.Marshal(e)
	if err != nil {
		l.metrics.logDropped.Add(1)
		return
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		l.metrics.logDropped.Add(1)
		return
	}
	select {
	case l.lines <- append(line, '\n'):
	default:
		l.metrics.logDropped.Add(1)
	}
}

// clean returns the matches as they may be logged; the caller's slice stays as it is.
func (l *decisionLog) clean(ms []engine.Match) []engine.Match {
	out := make([]engine.Match, len(ms))
	copy(out, ms)
	for i := range out {
		if out[i].Value != "" && (l.redact || holdsCredential(out[i].Field)) {
			out[i].Value = fmt.Sprintf("[redacted, %d bytes]", len(out[i].Value))
		}
	}
	return out
}

// holdsCredential reports fields whose value is a login by nature. They are redacted always.
func holdsCredential(field string) bool {
	collection, name, _ := strings.Cut(strings.ToLower(field), ":")
	switch collection {
	case "request_cookies":
		return true
	case "request_headers", "response_headers":
		switch name {
		case "authorization", "proxy-authorization", "cookie", "set-cookie":
			return true
		}
	}
	return false
}

// close writes out what is queued, but does not wait forever for a stuck output.
func (l *decisionLog) close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.lines)
	}
	l.mu.Unlock()
	select {
	case <-l.done:
	case <-time.After(logFlushGrace):
	}
}
