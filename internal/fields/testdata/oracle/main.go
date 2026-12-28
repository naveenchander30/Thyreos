// oracle writes test vectors: what Coraza v3.9.0 makes of a set of requests.
//
// It needs Coraza and go-ftw, which this module does not depend on, so it is not built with
// it. Copy this directory out of the repository, take go.mod and go.sum from bench/, remove the
// thyreos module from that go.mod, then, with GOFLAGS=-mod=mod:
//
//	go run . -out .../testdata                    # crs.json.gz, handwritten.json.gz
//	go run . -mutate 200000 -seed 1 -out /some/dir # mutated.json.gz, for THYREOS_VECTORS (paths, ':' between)
package main

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	crstests "github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/coreruleset/go-ftw/v2/test"
)

// text is a byte string; JSON holds each byte as the character with that number.
type text string

func (t text) MarshalJSON() ([]byte, error) {
	r := make([]rune, len(t))
	for i := 0; i < len(t); i++ {
		r[i] = rune(t[i])
	}
	return json.Marshal(string(r))
}

type pair [2]text

type vector struct {
	Name      string `json:"name"`
	Method    text   `json:"method"`
	URI       text   `json:"uri"`
	Proto     text   `json:"proto"`
	Headers   []pair `json:"headers"`
	Body      text   `json:"body,omitempty"`
	Processor string `json:"processor,omitempty"` // set by rules before the body is read
	Force     bool   `json:"force,omitempty"`
	Small     bool   `json:"small,omitempty"` // 5 arguments, 2 files, depth 4
	Want      want   `json:"want"`
}

type want struct {
	RequestLine     text   `json:"request_line"`
	URI             text   `json:"uri"`
	URIRaw          text   `json:"uri_raw"`
	Filename        text   `json:"filename"`
	Basename        text   `json:"basename"`
	Query           text   `json:"query"`
	URIError        bool   `json:"uri_error"`
	Headers         []pair `json:"headers"`
	Cookies         []pair `json:"cookies"`
	Get             []pair `json:"get"`
	Post            []pair `json:"post"`
	GetNames        []text `json:"get_names"`
	PostNames       []text `json:"post_names"`
	Files           []pair `json:"files"`
	PartHeads       []pair `json:"part_heads"`
	FilenameCharset []pair `json:"filename_charset"`
	XMLText         []text `json:"xml_text"`
	XMLAttrs        []text `json:"xml_attrs"`
	Processor       text   `json:"processor"`
	Body            text   `json:"body"`
	BodyLength      int    `json:"body_length"`
	ArgsSize        int    `json:"args_size"`
	FilesSize       int    `json:"files_size"`
	BodyError       text   `json:"body_error"`
	Strict          bool   `json:"strict"`
	ArgsLimit       bool   `json:"args_limit"`
}

type wafKey struct {
	processor    string
	force, small bool
}

var (
	wafs   = map[wafKey]coraza.WAF{}
	wafsMu sync.Mutex
)

func wafFor(k wafKey) coraza.WAF {
	wafsMu.Lock()
	defer wafsMu.Unlock()
	if w := wafs[k]; w != nil {
		return w
	}
	conf := "SecRuleEngine On\nSecRequestBodyAccess On\n"
	if k.processor != "" {
		conf += `SecAction "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=` + k.processor + "\"\n"
	}
	if k.force {
		conf += `SecAction "id:2,phase:1,pass,nolog,ctl:forceRequestBodyVariable=On"` + "\n"
	}
	if k.small {
		conf += "SecArgumentsLimit 5\nSecUploadFileLimit 2\nSecRequestBodyJsonDepthLimit 4\n"
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(conf))
	if err != nil {
		log.Fatal(err)
	}
	wafs[k] = w
	return w
}

func pairs(c collection.Collection) []pair {
	out := []pair{}
	for _, m := range c.FindAll() {
		out = append(out, pair{text(m.Key()), text(m.Value())})
	}
	return out
}

func values(c collection.Collection) []text {
	out := []text{}
	for _, m := range c.FindAll() {
		out = append(out, text(m.Value()))
	}
	return out
}

func ask(v *vector) {
	tx := wafFor(wafKey{v.Processor, v.Force, v.Small}).NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 1234, "192.0.2.2", 80)
	tx.ProcessURI(string(v.URI), string(v.Method), string(v.Proto))
	for _, h := range v.Headers {
		tx.AddRequestHeader(string(h[0]), string(h[1]))
	}
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte(v.Body)); err != nil {
		log.Fatal(err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		log.Fatal(err)
	}
	s := tx.(plugintypes.TransactionState).Variables()
	size, _ := strconv.Atoi(s.ArgsCombinedSize().FindAll()[0].Value())
	length, _ := strconv.Atoi(s.RequestBodyLength().Get())
	files, _ := strconv.Atoi(s.FilesCombinedSize().Get())
	uriError := false
	s.All(func(_ variables.RuleVariable, c collection.Collection) bool {
		if c != nil && c.Name() == "URI_PARSE_ERROR" {
			uriError = c.FindAll()[0].Value() == "1"
		}
		return true
	})
	v.Want = want{
		RequestLine: text(s.RequestLine().Get()), URI: text(s.RequestURI().Get()),
		URIRaw: text(s.RequestURIRaw().Get()), Filename: text(s.RequestFilename().Get()),
		Basename: text(s.RequestBasename().Get()), Query: text(s.QueryString().Get()),
		URIError: uriError,
		Headers:  pairs(s.RequestHeaders()), Cookies: pairs(s.RequestCookies()),
		Get: pairs(s.ArgsGet()), Post: pairs(s.ArgsPost()),
		GetNames: values(s.ArgsGetNames()), PostNames: values(s.ArgsPostNames()),
		Files: pairs(s.Files()), PartHeads: pairs(s.MultipartPartHeaders()),
		FilenameCharset: pairs(s.MultipartFilenameCharset()),
		XMLText:         xmlValues(s, "/*"), XMLAttrs: xmlValues(s, "//@*"),
		Processor: text(s.RequestBodyProcessor().Get()), Body: text(s.RequestBody().Get()),
		BodyLength: length, ArgsSize: size, FilesSize: files,
		BodyError: text(s.RequestBodyErrorMsg().Get()),
		Strict:    s.MultipartStrictError().Get() == "1",
		ArgsLimit: s.ArgumentsLimitReached().Get() == "1",
	}
	// Go's map order leaks into these.
	for _, l := range [][]pair{v.Want.Cookies, v.Want.PartHeads} {
		sort.Slice(l, func(i, j int) bool { return l[i][0]+"\x00"+l[i][1] < l[j][0]+"\x00"+l[j][1] })
	}
	if strings.EqualFold(string(v.Want.Processor), "JSON") {
		l := v.Want.Post
		sort.Slice(l, func(i, j int) bool { return l[i][0]+"\x00"+l[i][1] < l[j][0]+"\x00"+l[j][1] })
	}
	for _, l := range [][]text{v.Want.GetNames, v.Want.PostNames} {
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	}
}

func xmlValues(s plugintypes.TransactionVariables, key string) []text {
	out := []text{}
	for _, v := range s.RequestXML().Get(key) {
		out = append(out, text(v))
	}
	return out
}

var (
	xmlType  = regexp.MustCompile(`(?i)^(?:application(?:/soap\+|/)|text/)xml`)
	jsonType = regexp.MustCompile(`(?i)^application/(?:[a-z0-9.-]+\+)?json`)
)

func crsRequests() []vector {
	var out []vector
	seen := map[string]bool{}
	add := func(v vector) {
		key, _ := json.Marshal([]any{v.Method, v.URI, v.Headers, v.Body})
		if len(key) < 32<<10 && !seen[string(key)] {
			seen[string(key)] = true
			out = append(out, v)
		}
	}
	err := fs.WalkDir(crstests.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		data, _ := fs.ReadFile(crstests.FS, path)
		t, err := test.GetTestFromYaml(data, path)
		if err != nil {
			return err
		}
		for i := range t.Tests {
			for j := range t.Tests[i].Stages {
				in := test.NewInput(&t.Tests[i].Stages[j].Input)
				v := vector{Name: t.Tests[i].IdString()}
				if in.EncodedRequest != "" {
					raw, err := base64.StdEncoding.DecodeString(in.EncodedRequest)
					if err != nil || !parseRaw(&v, string(raw)) {
						continue
					}
				} else {
					v.Method, v.URI, v.Proto = text(in.GetMethod()), text(in.GetURI()), text(in.GetVersion())
					for _, h := range in.OrderedHeaders {
						v.Headers = append(v.Headers, pair{text(h.Name), text(h.Value)})
					}
					names := []string{}
					for n := range in.Headers {
						names = append(names, n)
					}
					sort.Strings(names)
					for _, n := range names {
						v.Headers = append(v.Headers, pair{text(n), text(in.Headers[n])})
					}
					v.Body = text(in.GetData())
				}
				ct := ""
				for _, h := range v.Headers {
					if strings.EqualFold(string(h[0]), "content-type") {
						ct = string(h[1])
						break
					}
				}
				if ct == "" && v.Body != "" {
					ct = "application/x-www-form-urlencoded"
					v.Headers = append(v.Headers, pair{"Content-Type", text(ct)})
				}
				if xmlType.MatchString(ct) {
					v.Processor = "XML"
				} else if jsonType.MatchString(ct) {
					v.Processor = "JSON"
				}
				add(v)
				if strings.HasPrefix(ct, "multipart/") && !strings.Contains(string(v.Body), "\r\n") {
					v.Name += "-crlf"
					v.Body = text(strings.ReplaceAll(string(v.Body), "\n", "\r\n"))
					add(v)
				}
			}
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	return out
}

func parseRaw(v *vector, raw string) bool {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	f := strings.SplitN(lines[0], " ", 3)
	if len(f) != 3 {
		return false
	}
	v.Method, v.URI, v.Proto, v.Body = text(f[0]), text(f[1]), text(f[2]), text(body)
	for _, l := range lines[1:] {
		n, val, _ := strings.Cut(l, ":")
		v.Headers = append(v.Headers, pair{text(n), text(val)})
	}
	return true
}

func write(path string, vs []vector) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	out := json.NewEncoder(f)
	if strings.HasSuffix(path, ".gz") {
		z := gzip.NewWriter(f)
		defer z.Close()
		out = json.NewEncoder(z)
	}
	out.SetEscapeHTML(false)
	var wg sync.WaitGroup
	const workers = 4
	for w := range workers {
		wg.Go(func() {
			for i := w; i < len(vs); i += workers {
				ask(&vs[i])
			}
		})
	}
	wg.Wait()
	for i := range vs {
		if err := out.Encode(&vs[i]); err != nil {
			log.Fatal(err)
		}
	}
	log.Printf("%s: %d requests", path, len(vs))
}

func main() {
	out := flag.String("out", ".", "directory to write to")
	mutate := flag.Int("mutate", 0, "write this many mutated requests instead")
	seed := flag.Int64("seed", 1, "for -mutate")
	flag.Parse()
	hand := handwritten()
	if *mutate == 0 {
		write(filepath.Join(*out, "handwritten.json.gz"), hand)
		write(filepath.Join(*out, "crs.json.gz"), crsRequests())
		return
	}
	rnd := rand.New(rand.NewSource(*seed))
	vs := make([]vector, *mutate)
	for i := range vs {
		vs[i] = mutated(rnd, hand)
		vs[i].Name = "mutated-" + strconv.Itoa(i)
	}
	write(filepath.Join(*out, "mutated.json.gz"), vs)
}
