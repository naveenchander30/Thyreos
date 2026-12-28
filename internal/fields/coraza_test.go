package fields

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

// The vectors in testdata say what Coraza v3.9.0 makes of a request. testdata/oracle writes
// them.

// text is a byte string; the vectors hold each byte as the character with that number.
type text string

func (t *text) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	*t = text(out)
	return nil
}

type pair [2]text

type vector struct {
	Name, Processor    string
	Method, URI, Proto text
	Headers            []pair
	Body               text
	Force, Small       bool
	Want               vectorWant
}

type vectorWant struct {
	RequestLine     text `json:"request_line"`
	URI             text
	URIRaw          text `json:"uri_raw"`
	Filename        text
	Basename        text
	Query           text
	URIError        bool `json:"uri_error"`
	Headers         []pair
	Cookies         []pair
	Get, Post       []pair
	GetNames        []text `json:"get_names"`
	PostNames       []text `json:"post_names"`
	Files           []pair
	PartHeads       []pair `json:"part_heads"`
	FilenameCharset []pair `json:"filename_charset"`
	XMLText         []text `json:"xml_text"`
	XMLAttrs        []text `json:"xml_attrs"`
	Processor       text
	Body            text
	BodyLength      int  `json:"body_length"`
	ArgsSize        int  `json:"args_size"`
	FilesSize       int  `json:"files_size"`
	BodyError       text `json:"body_error"`
	Strict          bool
	ArgsLimit       bool `json:"args_limit"`
}

func (v *vector) request() *httpmsg.Request {
	r := &httpmsg.Request{Method: string(v.Method), URI: string(v.URI), Proto: string(v.Proto), RemoteAddr: "192.0.2.1", Body: []byte(v.Body)}
	for _, h := range v.Headers {
		r.Headers = append(r.Headers, httpmsg.Header{Name: string(h[0]), Value: string(h[1])})
	}
	return r
}

func (v *vector) parse() *Parsed {
	var lim Limits
	if v.Small {
		lim = Limits{MaxArgs: 5, MaxFiles: 2, MaxJSONDepth: 4}
	}
	r := v.request()
	p := ParseHead(r, lim)
	if v.Processor != "" {
		p.BodyProcessor = v.Processor
	}
	ParseBody(p, r, lim, v.Force)
	return p
}

// eachVector calls f from several goroutines.
func eachVector(t *testing.T, path string, f func(*vector)) {
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	z, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := make(chan []byte, 64)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for line := range lines {
				var v vector
				if err := json.Unmarshal(line, &v); err != nil {
					t.Error(err)
					continue
				}
				f(&v)
			}
		})
	}
	in := bufio.NewScanner(z)
	in.Buffer(nil, 16<<20)
	for in.Scan() {
		lines <- bytes.Clone(in.Bytes())
	}
	close(lines)
	wg.Wait()
	if err := in.Err(); err != nil {
		t.Fatal(err)
	}
}

func toPairs(fs []Field) []pair {
	out := []pair{}
	for _, f := range fs {
		out = append(out, pair{text(f.Name), text(f.Value)})
	}
	return out
}

// grouped orders fields as Coraza's collections do: names in order of first appearance, case
// ignored, with all values of a name together.
func grouped(fs []Field) []pair {
	rank := map[string]int{}
	for _, f := range fs {
		if k := strings.ToLower(f.Name); rank[k] == 0 {
			rank[k] = len(rank) + 1
		}
	}
	fs = slices.Clone(fs)
	sort.SliceStable(fs, func(i, j int) bool {
		return rank[strings.ToLower(fs[i].Name)] < rank[strings.ToLower(fs[j].Name)]
	})
	return toPairs(fs)
}

func sorted(ps []pair) []pair {
	slices.SortFunc(ps, func(a, b pair) int { return strings.Compare(string(a[0]+"\x00"+a[1]), string(b[0]+"\x00"+b[1])) })
	return ps
}

// names lists the fields' names and the aliases that PHP gives them.
func names(fs []Field) []text {
	out := []text{}
	for _, f := range fs {
		out = append(out, text(f.Name))
		if a := PHPName(f.Name); f.Origin != FromJSON && a != "" && a != f.Name {
			out = append(out, text(a))
		}
	}
	slices.Sort(out)
	return out
}

func fieldValues(fs []Field) []text {
	out := []text{}
	for _, f := range fs {
		out = append(out, text(f.Value))
	}
	return out
}

// diff lists the variables in which p differs from Coraza's reading.
func (v *vector) diff(p *Parsed) map[string][2]any {
	w := &v.Want
	d := map[string][2]any{}
	str := func(name, got string, want text) {
		if got != string(want) {
			d[name] = [2]any{got, string(want)}
		}
	}
	list := func(name string, got, want []pair) {
		if !slices.Equal(got, want) {
			d[name] = [2]any{got, want}
		}
	}
	texts := func(name string, got, want []text) {
		if !slices.Equal(got, want) {
			d[name] = [2]any{got, want}
		}
	}
	val := func(name string, got, want any) {
		if got != want {
			d[name] = [2]any{got, want}
		}
	}
	str("RequestLine", p.RequestLine, w.RequestLine)
	str("URI", p.URI, w.URI)
	str("URIRaw", p.URIRaw, w.URIRaw)
	str("Filename", p.Filename, w.Filename)
	str("Basename", p.Basename, w.Basename)
	str("QueryString", p.QueryString, w.Query)
	val("URIError", p.URIError, w.URIError)
	for i := range w.Headers {
		w.Headers[i][0] = text(strings.ToLower(string(w.Headers[i][0])))
	}
	list("Headers", grouped(p.Headers), w.Headers)
	list("Cookies", sorted(toPairs(p.Cookies)), w.Cookies)
	list("ArgsGet", grouped(p.ArgsGet), w.Get)
	if strings.EqualFold(p.BodyProcessor, procJSON) {
		list("ArgsPost", sorted(toPairs(p.ArgsPost)), w.Post)
	} else {
		list("ArgsPost", grouped(p.ArgsPost), w.Post)
	}
	texts("ArgsGetNames", names(p.ArgsGet), w.GetNames)
	texts("ArgsPostNames", names(p.ArgsPost), w.PostNames)
	list("Files", grouped(p.Files), w.Files)
	list("PartHeads", sorted(toPairs(p.PartHeads)), w.PartHeads)
	list("FilenameCharset", grouped(p.FilenameCharset), w.FilenameCharset)
	texts("XMLText", fieldValues(p.XMLText), w.XMLText)
	texts("XMLAttrs", fieldValues(p.XMLAttrs), w.XMLAttrs)
	str("BodyProcessor", p.BodyProcessor, w.Processor)
	str("Body", p.Body, w.Body)
	val("BodyLength", p.BodyLength, w.BodyLength)
	val("ArgsSize", p.ArgsSize, w.ArgsSize)
	val("FilesSize", p.FilesSize, w.FilesSize)
	val("BodyError", p.BodyError != "", w.BodyError != "")
	val("MultipartStrict", p.MultipartStrict != "", w.Strict)
	val("ArgsLimit", p.ArgsLimit, w.ArgsLimit)
	return d
}

func compare(t *testing.T, path string) {
	var n, failed, wanted atomic.Int64
	eachVector(t, path, func(v *vector) {
		n.Add(1)
		p := v.parse()
		d := v.diff(p)
		if len(d) == 0 {
			return
		}
		if deliberate(v, p, d) {
			wanted.Add(1)
			return
		}
		if failed.Add(1) > 25 {
			return
		}
		for name, gw := range d {
			t.Errorf("%s: %s\n got  %.300q\n want %.300q\n uri %.200q headers %.300q\n body %.600q\n errors %q %q, Coraza %q", v.Name, name, gw[0], gw[1], v.URI, v.Headers, v.Body, p.BodyError, p.MultipartStrict, v.Want.BodyError)
		}
	})
	t.Logf("%s: %d requests, %d differ as intended, %d unexpectedly", filepath.Base(path), n.Load(), wanted.Load(), failed.Load())
	if n.Load() == 0 {
		t.Error("no vectors")
	}
}

// deliberate reports whether the differences in d are ones we want. The body error must agree.
func deliberate(v *vector, p *Parsed, d map[string][2]any) bool {
	only := func(names ...string) bool {
		for name := range d {
			if !slices.Contains(names, name) {
				return false
			}
		}
		return true
	}
	bad := v.Want.BodyError != "" && p.BodyError != ""
	switch strings.ToUpper(p.BodyProcessor) {
	case procXML:
		// Coraza forgets what it read before an error in the document.
		// We also refuse a few malformed declarations that it lets pass.
		return only("XMLText", "XMLAttrs", "ArgsLimit") && bad &&
			includes(p.XMLText, v.Want.XMLText) && includes(p.XMLAttrs, v.Want.XMLAttrs) ||
			strings.Contains(p.BodyError, errXMLDecl)
	case procJSON:
		// Coraza cuts a string at an invalid escape, or at a control character if there is
		// any escape; it drops a string without end (which may be one argument too many); and it takes the escape behind half a
		// surrogate pair for the other half, whatever it is.
		if !strings.Contains(string(v.Body), `\`) && strings.Count(string(v.Body), `"`)%2 == 0 {
			// No escape, and every string has an end. (Unless a stray quote is part of a
			// malformed number, but that only adds fields.)
			got := toPairs(p.ArgsPost)
			return !slices.ContainsFunc(v.Want.Post, func(w pair) bool { return !slices.Contains(got, w) })
		}
		if bad && p.ArgsLimit {
			return only("ArgsPost", "ArgsPostNames", "ArgsSize", "ArgsLimit")
		}
		body := strings.ToLower(string(v.Body))
		return only("ArgsPost", "ArgsPostNames", "ArgsSize") && (bad || strings.Contains(body, `\ud`))
	}
	return false
}

func includes(fs []Field, want []text) bool {
	have := fieldValues(fs)
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func TestCorazaVectors(t *testing.T) {
	for _, name := range []string{"handwritten.json.gz", "crs.json.gz"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			compare(t, filepath.Join("testdata", name))
		})
	}
	// More vectors, made with testdata/oracle -mutate.
	for _, path := range filepath.SplitList(os.Getenv("THYREOS_VECTORS")) {
		t.Run(filepath.Base(filepath.Dir(path)), func(t *testing.T) {
			t.Parallel()
			compare(t, path)
		})
	}
}
