// Package thyreosengine runs this repository's engine behind the bench's engine interface.
package thyreosengine

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/naveenchander30/thyreos/bench/engine"
	"github.com/naveenchander30/thyreos/bench/engine/corazaengine"
	corazafiles "github.com/naveenchander30/thyreos/bench/third_party/coraza"
	waf "github.com/naveenchander30/thyreos/engine"
)

// Options configures the engine like the Coraza baseline it is compared with.
type Options struct {
	Profile  corazaengine.Profile
	ErrorLog io.Writer // ModSecurity-style lines, read by the regression runner
}

// Engine is the thyreos engine with the Core Rule Set.
type Engine struct {
	waf  *waf.Engine
	log  io.Writer
	mu   sync.Mutex
	name string
}

// New loads the rule set.
func New(o Options) (*Engine, error) {
	crs := waf.CRSOptions{Setup: corazafiles.RecommendedConf + "\nSecRuleEngine On\n"}
	if o.Profile == corazaengine.CRSTest {
		crs.Setup = corazafiles.RecommendedConf + corazaengine.CRSTestSetup
	}
	text, err := waf.CRS(crs)
	if err != nil {
		return nil, err
	}
	e, err := waf.New(waf.Config{Rules: text, Files: waf.CRSFiles})
	if err != nil {
		return nil, err
	}
	return &Engine{waf: e, log: o.ErrorLog, name: "thyreos-" + string(o.Profile)}, nil
}

func (e *Engine) Name() string { return e.name }

func convert(r *engine.Request) *waf.Request {
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	out := &waf.Request{Method: r.Method, URI: r.URI, Proto: proto, RemoteAddr: r.ClientIP, Body: r.Body}
	out.Headers = append(out.Headers, waf.Header{Name: "Host", Value: r.Host})
	for _, h := range r.Headers {
		out.Headers = append(out.Headers, waf.Header(h))
	}
	return out
}

// Begin lets thyreos's own service use this engine, with the matches logged for the regression
// runner.
func (e *Engine) Begin(r *waf.Request) (waf.Transaction, waf.Decision) {
	tx, d := e.waf.Begin(r)
	e.write(d.Matches)
	return &logged{tx, e}, d
}

type logged struct {
	waf.Transaction
	e *Engine
}

func (l *logged) InspectResponse(r *waf.Response) waf.Decision {
	d := l.Transaction.InspectResponse(r)
	l.e.write(d.Matches)
	return d
}

func (l *logged) Close() { l.e.finish(l.Transaction) }

// Inspect judges one request.
func (e *Engine) Inspect(r *engine.Request) engine.Verdict {
	tx, d := e.waf.Begin(convert(r))
	e.write(d.Matches)
	e.finish(tx)
	v := engine.Verdict{Status: d.Status}
	for _, m := range d.Matches {
		v.Matches = append(v.Matches, engine.Match{RuleID: m.RuleID, Message: m.Message})
	}
	return v
}

// finish runs the logging phase. thyreos does not need it, but Coraza always runs it and the
// CPU benchmark should give both the same work.
func (e *Engine) finish(tx waf.Transaction) {
	if f, ok := tx.(waf.Finisher); ok {
		e.write(f.Finish())
	}
	tx.Close()
}

func (e *Engine) write(ms []waf.Match) {
	if e.log == nil {
		return
	}
	var sb strings.Builder
	for _, m := range ms {
		fmt.Fprintf(&sb, "thyreos: [id %q] [msg %q] [field %q] [data %s]\n",
			fmt.Sprint(m.RuleID), m.Message, m.Field, strings.ReplaceAll(m.Data, "\n", `\n`))
	}
	e.mu.Lock()
	_, _ = io.WriteString(e.log, sb.String())
	e.mu.Unlock()
}

// Wrap runs the engine as Go middleware, inspecting requests and buffered responses.
func (e *Engine) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		req := &engine.Request{Method: r.Method, URI: r.RequestURI, Proto: r.Proto, Host: r.Host, ClientIP: ip, Body: body}
		for name, vs := range r.Header {
			for _, v := range vs {
				req.Headers = append(req.Headers, engine.Header{Name: name, Value: v})
			}
		}
		// net/http takes the Host header away. On HTTP/1.1 an empty one was sent empty.
		out := convert(req)
		if r.Host == "" && !r.ProtoAtLeast(1, 1) {
			out.Headers = out.Headers[1:]
		}
		for _, te := range r.TransferEncoding {
			out.Headers = append(out.Headers, waf.Header{Name: "Transfer-Encoding", Value: te})
		}
		tx, d := e.waf.Begin(out)
		e.write(d.Matches)
		defer e.finish(tx)
		if d.Status != 0 {
			w.WriteHeader(d.Status)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		rec := &recorder{header: http.Header{}, status: 200}
		next.ServeHTTP(rec, r)
		resp := &waf.Response{Status: rec.status, Proto: "HTTP/1.1", Body: rec.body.Bytes()}
		for name, vs := range rec.header {
			for _, v := range vs {
				resp.Headers = append(resp.Headers, waf.Header{Name: name, Value: v})
			}
		}
		rd := tx.InspectResponse(resp)
		e.write(rd.Matches)
		if rd.Status != 0 {
			w.WriteHeader(rd.Status)
			return
		}
		for name, vs := range rec.header {
			w.Header()[name] = vs
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())
	})
}

type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(code int)        { r.status = code }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
