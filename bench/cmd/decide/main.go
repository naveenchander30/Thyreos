// decide is the WAF decision service of the benchmark.
//
// -mode forwardauth (default): Traefik's ForwardAuth middleware calls /check for every
// request, with the original method, URI, headers and body. The answer is 200 (forward the
// request) or the engine's blocking status, which Traefik returns to the client.
//
// -mode inline: the engine runs as Go middleware directly in front of the reflector backend,
// with no Traefik. That is how Coraza runs the regression suite in its own CI, so it is the
// reference the Traefik numbers are compared with.
//
// -mode service (thyreos only): thyreos's own inspection service, for its Traefik plugin.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	txhttp "github.com/corazawaf/coraza/v3/http"

	"github.com/naveenchander30/thyreos/bench/engine"
	"github.com/naveenchander30/thyreos/bench/engine/corazaengine"
	"github.com/naveenchander30/thyreos/bench/engine/thyreosengine"
	"github.com/naveenchander30/thyreos/bench/internal/reflector"
	waf "github.com/naveenchander30/thyreos/engine"
	"github.com/naveenchander30/thyreos/internal/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:19500", "listen address")
	mode := flag.String("mode", "forwardauth", "forwardauth | inline | service")
	profile := flag.String("profile", "default", "default (blocking, paranoia level 1) | crs-test (the regression-test setup)")
	name := flag.String("engine", "coraza", "coraza | thyreos")
	re2 := flag.Bool("re2", false, "Coraza with its RE2 add-on and literal prefilter")
	wafLog := flag.String("waf-log", "", "file for ModSecurity-style rule match lines (the regression runner reads it)")
	decisions := flag.String("decisions", "blocked", "which decisions to print as JSON lines on stdout: all | blocked | none")
	flag.Parse()

	var errLog io.Writer
	if *wafLog != "" {
		f, err := os.Create(*wafLog)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		errLog = f
	}
	var eng engine.Engine
	var inline func(http.Handler) http.Handler
	switch *name {
	case "coraza":
		e, err := corazaengine.New(corazaengine.Options{Profile: corazaengine.Profile(*profile), RE2: *re2, ErrorLog: errLog})
		if err != nil {
			log.Fatal(err)
		}
		eng, inline = e, func(h http.Handler) http.Handler { return txhttp.WrapHandler(e.WAF(), h) }
	case "thyreos":
		e, err := thyreosengine.New(thyreosengine.Options{Profile: corazaengine.Profile(*profile), ErrorLog: errLog})
		if err != nil {
			log.Fatal(err)
		}
		eng, inline = e, e.Wrap
	default:
		log.Fatalf("unknown engine %q", *name)
	}

	var handler http.Handler
	switch *mode {
	case "forwardauth":
		mux := http.NewServeMux()
		mux.Handle("/check", forwardAuth(eng, *decisions))
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, eng.Name()) })
		handler = mux
	case "service":
		insp, ok := eng.(waf.Inspector)
		if !ok {
			log.Fatal("-mode service needs -engine thyreos")
		}
		s, err := server.New(insp, server.Options{LogMode: server.LogNone})
		if err != nil {
			log.Fatal(err)
		}
		handler = s.Handler()
	case "inline":
		handler = inline(reflector.Handler())
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
	log.Printf("%s ready on %s (%s)", eng.Name(), *addr, *mode)
	log.Fatal(http.ListenAndServe(*addr, handler))
}

// forwardAuth rebuilds the client's request from what Traefik sends and asks the engine.
func forwardAuth(eng engine.Engine, decisions string) http.Handler {
	var mu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := &engine.Request{
			Method:   r.Header.Get("X-Forwarded-Method"),
			URI:      r.Header.Get("X-Forwarded-Uri"),
			Host:     r.Header.Get("X-Forwarded-Host"),
			ClientIP: strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]),
			Body:     body,
		}
		if req.Method == "" {
			req.Method = r.Method
		}
		for name, values := range r.Header {
			// Traefik's own additions describe the hop, not the client's request.
			if strings.HasPrefix(name, "X-Forwarded-") || name == "X-Real-Ip" {
				continue
			}
			for _, v := range values {
				req.Headers = append(req.Headers, engine.Header{Name: name, Value: v})
			}
		}
		v := eng.Inspect(req)

		if decisions == "all" || (decisions == "blocked" && v.Status != 0) {
			entry := map[string]any{"method": req.Method, "uri": req.URI, "body_bytes": len(body), "status": 200}
			if v.Status != 0 {
				entry["status"] = v.Status
				entry["rule"] = describe(v.Matches)
			}
			mu.Lock()
			_ = out.Encode(entry)
			mu.Unlock()
		}
		if v.Status != 0 {
			http.Error(w, "blocked by WAF", v.Status)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
}

// describe names the detection rules behind a block (Core Rule Set ids 910000-948999),
// or every rule that fired if none of them is a detection rule.
func describe(ms []engine.Match) string {
	var det, all []string
	for _, m := range ms {
		s := fmt.Sprintf("%d %s", m.RuleID, m.Message)
		all = append(all, s)
		if m.RuleID >= 910000 && m.RuleID < 949000 {
			det = append(det, s)
		}
	}
	if len(det) == 0 {
		det = all
	}
	if len(det) > 3 {
		det = append(det[:3], fmt.Sprintf("(+%d more)", len(det)-3))
	}
	return strings.Join(det, " + ")
}
