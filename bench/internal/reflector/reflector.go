// Package reflector is the test backend: albedo, the reflector the Core Rule Set regression
// tests are written against. It answers 200 to anything and can be told what to send back.
package reflector

import (
	"log/slog"
	"net/http"

	albedo "github.com/coreruleset/albedo/server"
)

// Handler returns the backend. Responses are labelled text/plain, as in Coraza's own
// regression run, so that response rules have a body they are configured to read.
func Handler() http.Handler {
	slog.SetLogLoggerLevel(slog.LevelWarn) // albedo logs every request at info level
	h := albedo.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		w.Header().Set("Content-Type", "text/plain")
		h.ServeHTTP(w, r)
	})
}
