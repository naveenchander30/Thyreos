// Package server is the inspection service: it receives HTTP messages from the Traefik plugin
// (/v1/request, /v1/response) or from Traefik's ForwardAuth middleware (/forwardauth), asks
// the engine, and logs and counts the decisions.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/naveenchander30/thyreos/engine"
)

// Policy says what happens to a message that could not be judged normally.
type Policy string

// The policies. Partial only applies to bodies over the limit.
const (
	PolicyBlock   Policy = "block"
	PolicyAllow   Policy = "allow"
	PolicyPartial Policy = "partial" // inspect the first MaxBody bytes
)

// Options configure a Server. Zero values mean the defaults named here.
type Options struct {
	MaxBody         int64  // bytes of a body that are inspected; 1 MiB
	BodyLimitAction Policy // PolicyBlock (413, the default) or PolicyPartial
	OnError         Policy // when the engine panics: PolicyBlock (503, the default) or PolicyAllow

	TransactionTTL      time.Duration // how long a request waits for its response; 60 s
	MaxTransactions     int           // 10,000
	MaxTransactionBytes int64         // request bytes kept by waiting transactions; 256 MiB

	DecisionLog io.Writer // default io.Discard
	LogMode     LogMode   // default LogBlocked
	LogRedact   bool      // replace every matched value in the log

	Logger *slog.Logger // operational messages; default slog.Default()
}

func (o *Options) setDefaults() {
	def := func(v *int64, d int64) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&o.MaxBody, 1<<20)
	def(&o.MaxTransactionBytes, 256<<20)
	if o.MaxTransactions <= 0 {
		o.MaxTransactions = 10_000
	}
	if o.TransactionTTL <= 0 {
		o.TransactionTTL = time.Minute
	}
	if o.BodyLimitAction == "" {
		o.BodyLimitAction = PolicyBlock
	}
	if o.OnError == "" {
		o.OnError = PolicyBlock
	}
	if o.DecisionLog == nil {
		o.DecisionLog = io.Discard
	}
	if o.LogMode == "" {
		o.LogMode = LogBlocked
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
}

func (o *Options) validate() error {
	if o.BodyLimitAction != PolicyBlock && o.BodyLimitAction != PolicyPartial {
		return fmt.Errorf("body limit action %q is not block or partial", o.BodyLimitAction)
	}
	if o.OnError != PolicyBlock && o.OnError != PolicyAllow {
		return fmt.Errorf("error action %q is not block or allow", o.OnError)
	}
	switch o.LogMode {
	case LogAll, LogBlocked, LogMatched, LogNone:
		return nil
	}
	return fmt.Errorf("log mode %q is not all, blocked, matched or none", o.LogMode)
}

// Server is the inspection service. Create it with New and end it with Close.
type Server struct {
	opts     Options
	engine   atomic.Pointer[engine.Inspector]
	metrics  metrics
	store    *store
	log      *decisionLog
	gate     *gate
	mux      *http.ServeMux
	admin    *http.ServeMux
	stopping atomic.Bool
	started  time.Time
	loaded   atomic.Int64 // unix seconds of the last engine change
}

// New returns a server that asks insp.
func New(insp engine.Inspector, opts Options) (*Server, error) {
	if insp == nil {
		return nil, errors.New("server: no engine")
	}
	opts.setDefaults()
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	s := &Server{opts: opts, gate: newGate(runtime.GOMAXPROCS(0)), mux: http.NewServeMux(), admin: http.NewServeMux(), started: time.Now()}
	s.engine.Store(&insp)
	s.loaded.Store(time.Now().Unix())
	s.store = newStore(opts.TransactionTTL, opts.MaxTransactions, opts.MaxTransactionBytes, &s.metrics, s.closeTx)
	s.log = newDecisionLog(opts.DecisionLog, opts.LogMode, opts.LogRedact, &s.metrics)

	s.mux.HandleFunc("POST /v1/request", s.handleRequest)
	s.mux.HandleFunc("POST /v1/response", s.handleResponse)
	s.mux.HandleFunc("/forwardauth", s.handleForwardAuth)
	for _, m := range []*http.ServeMux{s.mux, s.admin} {
		m.HandleFunc("GET /healthz", s.handleHealth)
		m.HandleFunc("GET /metrics", s.handleMetrics)
	}
	s.admin.HandleFunc("GET /admin/status", s.handleStatus)
	return s, nil
}

// Handler serves the plugin and ForwardAuth endpoints, /healthz and /metrics. Whoever can
// reach it can read what rules match: bind it to loopback or a private network.
func (s *Server) Handler() http.Handler { return s.mux }

// AdminHandler serves /admin/..., /healthz and /metrics.
func (s *Server) AdminHandler() http.Handler { return s.admin }

// HandleAdmin adds a handler to the admin address, for example for the learning mode. Patterns
// are those of http.ServeMux. Call it before serving.
func (s *Server) HandleAdmin(pattern string, h http.Handler) { s.admin.Handle(pattern, h) }

// Reload builds a new engine and puts it in place for the requests that follow. When build
// fails (or panics) the current engine stays. Open transactions finish on the engine they began on.
func (s *Server) Reload(build func() (engine.Inspector, error)) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic while building the engine: %v", p)
		}
		if err != nil {
			s.metrics.reloadFailures.Add(1)
		}
	}()
	next, err := build()
	if err != nil {
		return err
	}
	if next == nil {
		return errors.New("no engine was built")
	}
	s.engine.Store(&next)
	s.loaded.Store(time.Now().Unix())
	s.metrics.reloads.Add(1)
	return nil
}

// Serve accepts connections until ctx ends, then finishes the running requests (at most grace).
// admin may be nil. Close is still up to the caller.
func (s *Server) Serve(ctx context.Context, grace time.Duration, main, admin net.Listener) error {
	servers := []*http.Server{s.httpServer(s.mux)}
	listeners := []net.Listener{main}
	if admin != nil {
		servers = append(servers, s.httpServer(s.admin))
		listeners = append(listeners, admin)
	}
	failed := make(chan error, len(servers))
	for i, srv := range servers {
		go func() { failed <- srv.Serve(listeners[i]) }()
	}
	var err error
	select {
	case err = <-failed:
	case <-ctx.Done():
	}
	s.stopping.Store(true)
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	for _, srv := range servers {
		if e := srv.Shutdown(end); e != nil {
			err = errors.Join(err, e)
			_ = srv.Close()
		}
	}
	return err
}

func (s *Server) httpServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		// Longer than the plugin keeps idle connections, so that the plugin closes them first
		// and never sends a request into a closing connection.
		IdleTimeout: 2 * time.Minute,
		ErrorLog:    slog.NewLogLogger(s.opts.Logger.Handler(), slog.LevelWarn),
	}
}

// Close closes all open transactions and writes out the decision log.
func (s *Server) Close() {
	s.stopping.Store(true)
	s.store.shutdown()
	s.log.close()
}

// inspect runs one engine call, and logs and counts the outcome. A panic becomes a decision by the
// OnError policy.
func (s *Server) inspect(phase, id string, info requestInfo, respStatus int, call func() engine.Decision) (d engine.Decision) {
	start := time.Now()
	entry := logEntry{Time: start.UTC(), ID: id, Phase: phase, requestInfo: info, ResponseStatus: respStatus}
	func() {
		defer func() {
			if p := recover(); p != nil {
				s.metrics.panics.Add(1)
				s.opts.Logger.Error("engine panic", "request_id", id, "phase", phase, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
				entry.Error = "engine panic"
				d = engine.Decision{Action: engine.ActionAllow, Reason: "inspection failed"}
				if s.opts.OnError == PolicyBlock {
					d.Action, d.Status = engine.ActionBlock, http.StatusServiceUnavailable
				}
			}
		}()
		d = call()
	}()
	if d.Action == engine.ActionBlock && (d.Status < 400 || d.Status > 599) {
		d.Status = http.StatusForbidden
	}
	s.metrics.decision(phase, &d, time.Since(start))
	entry.Decision = d
	s.log.write(entry)
	return d
}

// tooBusy is the decision on a message that found no place in time.
func (s *Server) tooBusy() engine.Decision {
	s.metrics.busy.Add(1)
	d := engine.Decision{Action: engine.ActionAllow, Reason: "not inspected: too many messages at once"}
	if s.opts.OnError == PolicyBlock {
		d.Action, d.Status = engine.ActionBlock, http.StatusServiceUnavailable
	}
	return d
}

// sizeOf is the number of bytes a request makes the engine look at.
func sizeOf(req *engine.Request) int64 {
	size := int64(len(req.Body) + len(req.URI))
	for _, h := range req.Headers {
		size += int64(len(h.Name) + len(h.Value))
	}
	return size
}

// begin inspects a request. The transaction is nil after a panic, or if there was
// no room to inspect the request. The caller owns it.
func (s *Server) begin(ctx context.Context, id string, req *engine.Request, info requestInfo, over bool) (tx engine.Transaction, d engine.Decision) {
	refused, tooLong := s.overLimit(over)
	var release func()
	if !tooLong {
		if release = s.gate.enter(ctx, sizeOf(req), false); release != nil {
			defer release()
		}
	}
	d = s.inspect(phaseRequest, id, info, 0, func() engine.Decision {
		if tooLong {
			return refused
		}
		if release == nil {
			return s.tooBusy()
		}
		var d engine.Decision
		tx, d = (*s.engine.Load()).Begin(req)
		return d
	})
	return tx, d
}

// overLimit counts an oversized body, and decides if the policy is to refuse those.
func (s *Server) overLimit(over bool) (engine.Decision, bool) {
	if !over {
		return engine.Decision{}, false
	}
	s.metrics.bodyOver.Add(1)
	return engine.Decision{
		Action: engine.ActionBlock, Status: http.StatusRequestEntityTooLarge,
		Reason: fmt.Sprintf("body over the limit of %d bytes", s.opts.MaxBody),
	}, s.opts.BodyLimitAction == PolicyBlock
}

func (s *Server) closeTx(tx engine.Transaction) {
	if tx == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			s.metrics.panics.Add(1)
			s.opts.Logger.Error("engine panic while closing a transaction", "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	tx.Close()
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	return hex.EncodeToString(b[:])
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if s.stopping.Load() {
		http.Error(w, "stopping", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok\n")
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	s.metrics.write(w, s.store.len())
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	s.answer(w, map[string]any{
		"started":           s.started.UTC().Truncate(time.Second),
		"rules_loaded":      time.Unix(s.loaded.Load(), 0).UTC(),
		"reloads":           s.metrics.reloads.Load(),
		"reload_failures":   s.metrics.reloadFailures.Load(),
		"open_transactions": s.store.len(),
	})
}

func (s *Server) answer(w http.ResponseWriter, v any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		s.opts.Logger.Error("encode answer", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(b)
	return err == nil
}
