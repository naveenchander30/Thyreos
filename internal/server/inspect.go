package server

import (
	"mime"
	"net/http"

	"github.com/naveenchander30/thyreos/engine"
)

// verdict is the answer to /v1/request and /v1/response. RequestID is the id the decision is
// logged under; the plugin shows it to a blocked client.
type verdict struct {
	Decision    engine.Decision `json:"decision"`
	RequestID   string          `json:"request_id"`
	Transaction string          `json:"transaction,omitempty"`
}

// bad refuses a call that breaks the protocol.
func (s *Server) bad(w http.ResponseWriter, status int, msg string) {
	s.metrics.badFrames.Add(1)
	http.Error(w, msg, status)
}

// readFrame reads a whole message and answers the caller itself when it is malformed.
func (s *Server) readFrame(w http.ResponseWriter, r *http.Request, head any) (body []byte, over, ok bool) {
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != ContentType {
		s.bad(w, http.StatusUnsupportedMediaType, "expected "+ContentType)
		return nil, false, false
	}
	err := readHead(r.Body, head)
	if err == nil {
		body, over, err = readBody(r.Body, s.opts.MaxBody)
	}
	if err != nil {
		s.bad(w, http.StatusBadRequest, err.Error())
		return nil, false, false
	}
	return body, over, true
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request) {
	var head requestHead
	body, over, ok := s.readFrame(w, r, &head)
	if !ok {
		return
	}
	if len(head.URIBase64) > 0 {
		head.URI = string(head.URIBase64)
	}
	if head.Method == "" || head.URI == "" {
		s.bad(w, http.StatusBadRequest, "frame head: method and uri are required")
		return
	}
	req := &engine.Request{
		Method: head.Method, URI: head.URI, Proto: head.Proto, RemoteAddr: head.RemoteAddr,
		Headers: toHeaders(head.Headers), Body: body,
		BodyTruncated: over || head.BodyTruncated,
	}
	id, info := newID(), infoOf(req)
	tx, d := s.begin(r.Context(), id, req, info, over)
	v := verdict{Decision: d, RequestID: id}
	if tx != nil {
		if d.Action == engine.ActionAllow && head.ExpectResponse && r.Context().Err() == nil {
			if s.store.add(&transaction{id: id, tx: tx, size: sizeOf(req), info: info}) {
				v.Transaction = id
			}
		} else {
			s.closeTx(tx)
		}
	}
	if !s.answer(w, v) && v.Transaction != "" {
		if t := s.store.take(id); t != nil {
			s.closeTx(t.tx)
		}
	}
}

func (s *Server) handleResponse(w http.ResponseWriter, r *http.Request) {
	var head responseHead
	body, over, ok := s.readFrame(w, r, &head)
	if !ok {
		return
	}
	t := s.store.take(head.Transaction)
	if t == nil {
		s.metrics.unknownTx.Add(1)
		http.Error(w, "unknown or expired transaction", http.StatusNotFound)
		return
	}
	defer s.closeTx(t.tx)
	if head.Discard {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if over { // long answers are normal: inspect the first part, whatever the request policy
		s.metrics.bodyOver.Add(1)
	}
	resp := &engine.Response{Status: head.Status, Proto: head.Proto, Headers: toHeaders(head.Headers), Body: body}
	release := s.gate.enter(r.Context(), int64(len(body)), true)
	if release != nil {
		defer release()
	}
	d := s.inspect(phaseResponse, t.id, t.info, head.Status, func() engine.Decision {
		if release == nil {
			return s.tooBusy()
		}
		return t.tx.InspectResponse(resp)
	})
	s.answer(w, verdict{Decision: d, RequestID: t.id})
}
