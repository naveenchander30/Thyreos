package server

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/naveenchander30/thyreos/engine"
)

// ContentType is the media type of a framed message.
const ContentType = "application/x-thyreos-1"

// maxHead has room for the 1 MiB of headers that Traefik accepts: JSON writes some characters as six.
const maxHead = 8 << 20

// drainLimit bounds how much of an oversized message is read and dropped, so that the sender
// gets to read the answer instead of failing on a closed connection.
const drainLimit = 64 << 20

// header is a header line on the wire: ["name","value"], or ["name","<base64>","b64"] when
// the value is not valid UTF-8, which a JSON string cannot carry unchanged.
type header engine.Header

func (h *header) UnmarshalJSON(b []byte) error {
	var parts []string
	if err := json.Unmarshal(b, &parts); err != nil {
		return err
	}
	switch {
	case len(parts) == 2:
	case len(parts) == 3 && parts[2] == "b64":
		raw, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return fmt.Errorf("header value: %w", err)
		}
		parts[1] = string(raw)
	default:
		return errors.New(`a header must be ["name","value"] or ["name","<base64>","b64"]`)
	}
	h.Name, h.Value = parts[0], parts[1]
	return nil
}

func toHeaders(hs []header) []engine.Header {
	out := make([]engine.Header, len(hs))
	for i, h := range hs {
		out[i] = engine.Header(h)
	}
	return out
}

type requestHead struct {
	Method         string   `json:"method"`
	URI            string   `json:"uri"`
	URIBase64      []byte   `json:"uri_b64"` // replaces uri when that is not valid UTF-8
	Proto          string   `json:"proto"`
	RemoteAddr     string   `json:"remote_addr"`
	Headers        []header `json:"headers"`
	ExpectResponse bool     `json:"expect_response"`
	BodyTruncated  bool     `json:"body_truncated"` // the body is only the start of what was sent
}

type responseHead struct {
	Transaction string   `json:"transaction"`
	Status      int      `json:"status"`
	Proto       string   `json:"proto"`
	Headers     []header `json:"headers"`
	// Discard closes the transaction without inspection: the response is of no interest.
	Discard bool `json:"discard"`
}

// readHead reads the length and the JSON head of a frame into v, leaving r at the body.
func readHead(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return fmt.Errorf("frame length: %w", err)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxHead {
		return fmt.Errorf("frame head of %d bytes is over the limit of %d", n, maxHead)
	}
	// Grow with what arrives: the announced length alone must not cost memory.
	var buf bytes.Buffer
	if m, err := io.CopyN(&buf, r, int64(n)); err != nil {
		return fmt.Errorf("frame head ends after %d of %d bytes: %w", m, n, err)
	}
	dec := json.NewDecoder(&buf)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("frame head: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("frame head: data after the JSON object")
	}
	return nil
}

// readBody reads at most limit bytes. over reports that there was more.
func readBody(r io.Reader, limit int64) (body []byte, over bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(body)) <= limit {
		return body, false, nil
	}
	_, _ = io.CopyN(io.Discard, r, drainLimit)
	return body[:limit:limit], true, nil
}
