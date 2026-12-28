// diff looks for requests that thyreos and Coraza judge differently.
//
// It takes the requests of the Core Rule Set's regression tests, moves their payloads to other
// places (query, form, JSON, multipart, XML, headers, cookies), damages and re-encodes them,
// and compares which rules fire in the two engines at paranoia level 4. The regression suite
// only checks one rule per request; this checks all of them.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"math/rand"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	crstests "github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	"github.com/coreruleset/ftw-tests-schema/v2/types"
	"github.com/coreruleset/go-ftw/v2/test"

	"github.com/naveenchander30/thyreos/bench/engine"
	"github.com/naveenchander30/thyreos/bench/engine/corazaengine"
	"github.com/naveenchander30/thyreos/bench/engine/thyreosengine"
)

type difference struct {
	count   int
	example *engine.Request
}

func main() {
	duration := flag.Duration("duration", 45*time.Second, "how long to look")
	seed := flag.Int64("seed", 1, "random seed")
	workers := flag.Int("workers", 3, "how many requests to compare at once")
	examples := flag.Bool("examples", true, "print one request for every difference")
	re2 := flag.Bool("re2", false, "compare with Coraza's RE2 add-on: faster, but not the reference")
	mutate := flag.Bool("mutate", true, "false: compare the regression requests as they are, once")
	flag.Parse()

	corpus, payloads := load()
	coraza, err := corazaengine.New(corazaengine.Options{Profile: corazaengine.CRSTest, RE2: *re2})
	if err != nil {
		log.Fatal(err)
	}
	thyreos, err := thyreosengine.New(thyreosengine.Options{Profile: corazaengine.CRSTest})
	if err != nil {
		log.Fatal(err)
	}

	var mu sync.Mutex
	diffs := map[string]*difference{}
	compared, differing, rules, unstable := 0, 0, 0, 0
	compare := func(r *engine.Request) {
		a, b := fired(coraza.Inspect(r)), fired(thyreos.Inspect(r))
		stable := true
		if !maps.Equal(a, b) {
			// Coraza keeps arguments in Go maps, whose order changes: do not blame thyreos for
			// what Coraza answers differently to the same request.
			for range 6 {
				stable = stable && maps.Equal(a, fired(coraza.Inspect(r)))
			}
		}
		mu.Lock()
		defer mu.Unlock()
		compared++
		if !stable {
			unstable++
			return
		}
		rules += len(a)
		differ := false
		note := func(key string) {
			differ = true
			d := diffs[key]
			if d == nil {
				d = &difference{}
				diffs[key] = d
			}
			d.count++
			if d.example == nil || size(r) < size(d.example) {
				d.example = r
			}
		}
		for id := range a {
			if !b[id] {
				note(fmt.Sprintf("%d only in Coraza", id))
			}
		}
		for id := range b {
			if !a[id] {
				note(fmt.Sprintf("%d only in thyreos", id))
			}
		}
		if differ {
			differing++
		}
	}

	end := time.Now().Add(*duration)
	var wg sync.WaitGroup
	for w := range *workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rnd := rand.New(rand.NewSource(*seed + int64(w)))
			for i := w; ; i += *workers {
				if !*mutate {
					if i >= len(corpus) {
						return
					}
					compare(corpus[i])
					continue
				}
				if time.Now().After(end) {
					return
				}
				compare(mutated(rnd, corpus, payloads))
			}
		}()
	}
	wg.Wait()

	fmt.Printf("%d requests compared, %d rule matches in Coraza, %d requests judged differently\n"+
		"%d more differ, but there Coraza also differs from itself when asked again\n", compared, rules, differing, unstable)
	keys := make([]string, 0, len(diffs))
	for k := range diffs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return diffs[keys[i]].count > diffs[keys[j]].count })
	for _, k := range keys {
		fmt.Printf("%6d  %s\n", diffs[k].count, k)
		if *examples {
			r := diffs[k].example
			h, _ := json.Marshal(r.Headers)
			fmt.Printf("        %s %q\n        %.300s\n        %.400q\n", r.Method, r.URI, h, r.Body)
		}
	}
}

func size(r *engine.Request) int {
	n := len(r.URI) + len(r.Body)
	for _, h := range r.Headers {
		n += len(h.Name) + len(h.Value)
	}
	return n
}

// fired returns the detection rules of a verdict. The summary rules (949, 959, 980) follow
// from the others, and the setup rules (901) are nolog: only Coraza lists those.
func fired(v engine.Verdict) map[int]bool {
	out := map[int]bool{}
	for _, m := range v.Matches {
		if f := m.RuleID / 1000; f != 901 && f != 949 && f != 959 && f != 980 && m.Message != "" {
			out[m.RuleID] = true
		}
	}
	return out
}

func load() (reqs []*engine.Request, payloads []string) {
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && len(s) < 4096 && !seen[s] {
			seen[s] = true
			payloads = append(payloads, s)
		}
	}
	err := fs.WalkDir(crstests.FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		data, err := fs.ReadFile(crstests.FS, p)
		if err != nil {
			return err
		}
		t, err := test.GetTestFromYaml(data, p)
		if err != nil {
			return err
		}
		for _, c := range t.Tests {
			for _, s := range c.Stages {
				in := s.Input
				if in.EncodedRequest != "" {
					continue
				}
				r := &engine.Request{Method: "GET", URI: "/", Proto: "HTTP/1.1", Host: "localhost", ClientIP: "127.0.0.1"}
				if in.Method != nil {
					r.Method = *in.Method
				}
				if in.URI != nil {
					r.URI = *in.URI
				}
				hasType := false
				headers := in.OrderedHeaders
				if len(headers) == 0 {
					names := make([]string, 0, len(in.Headers))
					for n := range in.Headers {
						names = append(names, n)
					}
					sort.Strings(names)
					for _, n := range names {
						headers = append(headers, types.HeaderTuple{Name: n, Value: in.Headers[n]})
					}
				}
				for _, h := range headers {
					if strings.EqualFold(h.Name, "Host") {
						r.Host = h.Value
						continue
					}
					hasType = hasType || strings.EqualFold(h.Name, "Content-Type")
					r.Headers = append(r.Headers, engine.Header{Name: h.Name, Value: h.Value})
					add(h.Value)
				}
				if in.Data != nil {
					r.Body = []byte(*in.Data)
				} else if in.EncodedData != nil {
					r.Body, _ = base64.StdEncoding.DecodeString(*in.EncodedData)
				}
				if len(r.Body) > 0 {
					if !hasType {
						r.Headers = append(r.Headers, engine.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
					}
					r.Headers = append(r.Headers, engine.Header{Name: "Content-Length", Value: fmt.Sprint(len(r.Body))})
				}
				reqs = append(reqs, r)
				_, q, _ := strings.Cut(r.URI, "?")
				for _, part := range []string{q, string(r.Body)} {
					add(part)
					for _, kv := range strings.Split(part, "&") {
						if _, v, ok := strings.Cut(kv, "="); ok {
							if u, err := url.QueryUnescape(v); err == nil {
								add(u)
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	return reqs, payloads
}

func pick(r *rand.Rand, s []string) string { return s[r.Intn(len(s))] }

// value returns a payload, sometimes damaged, joined with another or encoded once more.
func value(r *rand.Rand, payloads []string) string {
	v := pick(r, payloads)
	if len(v) > 600 {
		i := r.Intn(len(v) - 500)
		v = v[i : i+500]
	}
	switch r.Intn(8) {
	case 0:
		v += pick(r, []string{"", " ", ";", "'", "\"", "\n", "&&", "<!--"}) + pick(r, payloads)
	case 1:
		if len(v) > 1 {
			v = v[r.Intn(len(v)):]
		}
	case 2:
		b := []byte(v)
		for range 1 + r.Intn(3) {
			b[r.Intn(len(b))] = byte(r.Intn(256))
		}
		v = string(b)
	case 3:
		v = url.QueryEscape(v)
	case 4:
		v = strings.ToUpper(v)
	case 5:
		v = base64.StdEncoding.EncodeToString([]byte(v))
	}
	return v
}

func mutated(r *rand.Rand, corpus []*engine.Request, payloads []string) *engine.Request {
	q := *corpus[r.Intn(len(corpus))]
	q.Headers = append([]engine.Header(nil), q.Headers...)
	name := pick(r, []string{"q", "id", "file", "json", "a[b]", "user.name", "x-y", "é", "comment"})
	v := value(r, payloads)
	body := func(contentType, text string) {
		q.Method = "POST"
		keep := q.Headers[:0]
		for _, h := range q.Headers {
			if !strings.EqualFold(h.Name, "Content-Type") && !strings.EqualFold(h.Name, "Content-Length") {
				keep = append(keep, h)
			}
		}
		q.Body = []byte(text)
		q.Headers = append(keep, engine.Header{Name: "Content-Type", Value: contentType}, engine.Header{Name: "Content-Length", Value: fmt.Sprint(len(text))})
	}
	switch r.Intn(9) {
	case 0:
		q.URI = "/p?" + url.QueryEscape(name) + "=" + url.QueryEscape(v)
	case 1:
		q.URI = "/" + (&url.URL{Path: v}).EscapedPath()
	case 2:
		body("application/x-www-form-urlencoded", url.QueryEscape(name)+"="+url.QueryEscape(v)+"&b="+url.QueryEscape(value(r, payloads)))
	case 3:
		text, _ := json.Marshal(map[string]any{name: v, "list": []any{1, value(r, payloads), nil, true}})
		body("application/json", string(text))
	case 4:
		body("multipart/form-data; boundary=xyz", "--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"+v+
			"\r\n--xyz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n--xyz--\r\n")
	case 5:
		text := strings.NewReplacer("&", "&amp;", "<", "&lt;", "\"", "&quot;").Replace(v)
		body("application/xml", "<a b=\""+text+"\"><c>"+text+"</c></a>")
	case 6:
		clean := strings.Map(func(c rune) rune {
			if c < ' ' {
				return -1
			}
			return c
		}, v)
		q.Headers = append(q.Headers, engine.Header{Name: pick(r, []string{"X-Test", "Referer", "User-Agent", "Cookie", "X-Forwarded-For"}), Value: clean})
	case 7:
		q.Headers = append(q.Headers, engine.Header{Name: "Cookie", Value: "sid=1; " + name + "=" + url.QueryEscape(v)})
	case 8: // the regression request itself
	}
	return &q
}
