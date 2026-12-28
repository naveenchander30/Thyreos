package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/naveenchander30/thyreos/engine"
)

// hopHeaders are written by Traefik. They describe the call to this service, not the client's
// request, and the application never gets to see them in this form.
var hopHeaders = map[string]bool{
	"X-Forwarded-For": true, "X-Forwarded-Host": true, "X-Forwarded-Method": true,
	"X-Forwarded-Port": true, "X-Forwarded-Proto": true, "X-Forwarded-Server": true,
	"X-Forwarded-Uri": true, "X-Real-Ip": true,
}

// handleForwardAuth answers Traefik's ForwardAuth middleware: 200 lets the request through,
// anything else goes to the client as it is.
func (s *Server) handleForwardAuth(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Forwarded-Method") == "" || r.Header.Get("X-Forwarded-Uri") == "" {
		s.bad(w, http.StatusBadRequest, "not a ForwardAuth request: X-Forwarded-Method or X-Forwarded-Uri is missing")
		return
	}
	body, over, err := readBody(r.Body, s.opts.MaxBody)
	if err != nil {
		s.bad(w, http.StatusBadRequest, "request body: "+err.Error())
		return
	}
	req := fromForwardAuth(r, body)
	req.BodyTruncated = over
	id := newID()
	tx, d := s.begin(r.Context(), id, req, infoOf(req), over)
	s.closeTx(tx) // ForwardAuth never shows the response
	w.Header().Set("X-Request-Id", id)
	if d.Action != engine.ActionBlock {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(d.Status)
	fmt.Fprintf(w, "Request blocked.\nRequest ID: %s\n", id)
}

// fromForwardAuth rebuilds the client's request. ForwardAuth does not tell the client's
// protocol version, so HTTP/1.1 is assumed.
func fromForwardAuth(r *http.Request, body []byte) *engine.Request {
	req := &engine.Request{
		Method:     r.Header.Get("X-Forwarded-Method"),
		URI:        r.Header.Get("X-Forwarded-Uri"),
		Proto:      "HTTP/1.1",
		RemoteAddr: lastAddr(r.Header.Values("X-Forwarded-For")),
		Body:       body,
	}
	if host := r.Header.Get("X-Forwarded-Host"); host != "" {
		req.Headers = append(req.Headers, engine.Header{Name: "Host", Value: host})
	}
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		if !hopHeaders[name] {
			names = append(names, name)
		}
	}
	slices.Sort(names) // Go lost the original order; a fixed one keeps decisions repeatable
	for _, name := range names {
		for _, v := range r.Header[name] {
			req.Headers = append(req.Headers, engine.Header{Name: name, Value: v})
		}
	}
	if len(r.TransferEncoding) > 0 {
		req.Headers = append(req.Headers, engine.Header{Name: "Transfer-Encoding", Value: strings.Join(r.TransferEncoding, ", ")})
	}
	return req
}

// lastAddr returns the last address of X-Forwarded-For: the peer Traefik itself saw. Those
// before it, if any, were supplied by that peer.
func lastAddr(values []string) string {
	if len(values) == 0 {
		return ""
	}
	v := values[len(values)-1]
	if i := strings.LastIndexByte(v, ','); i >= 0 {
		v = v[i+1:]
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}
