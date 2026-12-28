package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http/httputil"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/naveenchander30/thyreos/engine"
)

// maxRawHead is the room for the request line and headers on top of max_body.
const maxRawHead = 1 << 20

func explain(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runExplain(args, stdin, stdout, stderr, buildEngine)
}

func runExplain(args []string, stdin io.Reader, stdout, stderr io.Writer, build func(Config) (engine.Inspector, error)) error {
	fs := flag.NewFlagSet("thyreos explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	load := configFlags(fs)
	asJSON := fs.Bool("json", false, "print the decision as JSON")
	client := fs.String("remote-addr", "127.0.0.1", "client address the request came from")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	if _, err := netip.ParseAddr(*client); err != nil {
		return fmt.Errorf("-remote-addr: %w", err)
	}
	cfg, err := load()
	if err != nil {
		return err
	}
	in := stdin
	if name := fs.Arg(0); name != "" && name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	limit := cfg.MaxBody + maxRawHead
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return fmt.Errorf("the request is larger than %d bytes", limit)
	}
	req, err := parseRaw(raw)
	if err != nil {
		return err
	}
	req.RemoteAddr = *client
	if int64(len(req.Body)) > cfg.MaxBody {
		if cfg.BodyLimitAction == "block" {
			return fmt.Errorf("the body is over max_body (%d bytes): serve refuses it with 413 before looking at any rule", cfg.MaxBody)
		}
		req.Body = req.Body[:cfg.MaxBody]
	}
	eng, err := build(cfg)
	if err != nil {
		return fmt.Errorf("build the engine: %w", err)
	}
	tx, d := eng.Begin(req)
	defer tx.Close()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	}
	return printDecision(stdout, req, d)
}

// parseRaw splits a raw request without judging it: odd requests are the interesting ones.
// Lines may end in LF, as in files written by hand.
func parseRaw(raw []byte) (*engine.Request, error) {
	next := func() (string, bool) {
		line, rest, found := bytes.Cut(raw, []byte("\n"))
		raw = rest
		return string(bytes.TrimSuffix(line, []byte("\r"))), found || len(line) > 0
	}
	line, _ := next()
	for line == "" && len(raw) > 0 {
		line, _ = next()
	}
	method, rest, ok := strings.Cut(line, " ")
	if !ok || method == "" {
		return nil, fmt.Errorf("%q is not a request line such as \"GET /path HTTP/1.1\"", clip(line))
	}
	req := &engine.Request{Method: method, URI: rest, Proto: "HTTP/1.1"}
	if i := strings.LastIndexByte(rest, ' '); i >= 0 && strings.HasPrefix(rest[i+1:], "HTTP/") {
		req.URI, req.Proto = rest[:i], rest[i+1:]
	}
	if req.URI == "" {
		return nil, errors.New("the request line has no path")
	}

	length, chunked := -1, false
	for {
		line, more := next()
		if line == "" || !more {
			break
		}
		if n := len(req.Headers); n > 0 && (line[0] == ' ' || line[0] == '\t') {
			req.Headers[n-1].Value += " " + strings.TrimSpace(line) // obsolete line folding
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("%q is not a header", clip(line))
		}
		value = strings.Trim(value, " \t")
		req.Headers = append(req.Headers, engine.Header{Name: name, Value: value})
		switch strings.ToLower(name) {
		case "content-length":
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				length = n
			}
		case "transfer-encoding":
			chunked = strings.EqualFold(value, "chunked")
		}
	}

	req.Body = raw
	switch {
	case chunked:
		body, err := io.ReadAll(httputil.NewChunkedReader(bytes.NewReader(raw)))
		if err != nil {
			return nil, fmt.Errorf("chunked body: %w", err)
		}
		req.Body = body
	case length >= 0 && length < len(raw):
		req.Body = raw[:length] // for example the newline an editor adds to a file
	}
	return req, nil
}

func clip(s string) string { return s[:min(len(s), 80)] }

// printDecision prints everything that comes from the request quoted, so that it cannot
// control the terminal.
func printDecision(w io.Writer, req *engine.Request, d engine.Decision) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Request:  %q %q, %d header(s), %d body byte(s)\n", clip(req.Method), clip(req.URI), len(req.Headers), len(req.Body))
	if d.Action == engine.ActionBlock {
		fmt.Fprintf(&b, "Decision: BLOCK with status %d\n", d.Status)
	} else {
		fmt.Fprintf(&b, "Decision: ALLOW\n")
	}
	if d.Reason != "" {
		fmt.Fprintf(&b, "Reason:   %s\n", printable(d.Reason))
	}
	if d.RuleID != 0 {
		fmt.Fprintf(&b, "Rule:     %d stopped the request\n", d.RuleID)
	}
	fmt.Fprintf(&b, "Score:    %d, blocks from %d\n", d.Score, d.Threshold)
	limit := "no limit"
	if d.Work.Limit > 0 {
		limit = fmt.Sprintf("limit %d", d.Work.Limit)
	}
	if d.Work.Exceeded {
		limit += ", EXCEEDED: not every rule ran"
	}
	fmt.Fprintf(&b, "Work:     %d units, %s\n", d.Work.Used, limit)

	if len(d.Matches) == 0 {
		b.WriteString("\nNo rule matched.\n")
		_, err := w.Write(b.Bytes())
		return err
	}
	b.WriteString("\n")
	t := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "SCORE\tRULE\tLEVEL\tSEVERITY\tFIELD\tMESSAGE")
	total := 0
	for _, m := range d.Matches {
		total += m.ScoreAdded
		level := "-"
		if m.ParanoiaLevel > 0 {
			level = strconv.Itoa(m.ParanoiaLevel)
		}
		fmt.Fprintf(t, "%+d\t%d\t%s\t%s\t%s\t%s\n", m.ScoreAdded, m.RuleID, level, orDash(m.Severity), orDash(m.Field), printable(m.Message))
	}
	fmt.Fprintf(t, "%+d\ttotal\t\t\t\t\n", total)
	if err := t.Flush(); err != nil {
		return err
	}
	for _, m := range d.Matches {
		fmt.Fprintf(&b, "\n%d  %s\n", m.RuleID, printable(m.Message))
		field := orDash(m.Field)
		if m.Origin != "" {
			field += " (from " + printable(m.Origin) + ")"
		}
		fmt.Fprintf(&b, "  field:       %s\n", field)
		if len(m.Transforms) > 0 {
			fmt.Fprintf(&b, "  transformed: %s\n", printable(strings.Join(m.Transforms, " > ")))
		}
		fmt.Fprintf(&b, "  value:       %q\n", m.Value)
		if len(m.Tags) > 0 {
			fmt.Fprintf(&b, "  tags:        %s\n", printable(strings.Join(m.Tags, ", ")))
		}
	}
	_, err := w.Write(b.Bytes())
	return err
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return printable(s)
}

// printable is strconv.Quote without the quotes: rule text and field names may contain parts
// of the request.
func printable(s string) string {
	q := strconv.Quote(s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}
