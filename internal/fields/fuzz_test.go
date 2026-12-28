package fields

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"mime/multipart"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

func seeds(f *testing.F, processor string, add func(*vector)) {
	z := &testing.T{}
	var mu sync.Mutex
	eachVector(z, filepath.Join("testdata", "handwritten.json.gz"), func(v *vector) {
		mu.Lock()
		defer mu.Unlock()
		if len(v.Body)+len(v.URI) < 2000 && (processor == "" || string(v.Want.Processor) == processor) {
			add(v)
		}
	})
}

func FuzzHead(f *testing.F) {
	seeds(f, "", func(v *vector) {
		value := ""
		if len(v.Headers) > 0 {
			value = string(v.Headers[0][1])
		}
		f.Add(string(v.Method), string(v.URI), value)
	})
	f.Fuzz(func(t *testing.T, method, uri, cookie string) {
		p := ParseHead(&httpmsg.Request{Method: method, URI: uri, Proto: "HTTP/1.1",
			Headers: []httpmsg.Header{{Name: "Cookie", Value: cookie}, {Name: cookie, Value: uri}}}, Limits{})
		if !strings.HasSuffix(p.Filename, p.Basename) {
			t.Errorf("basename %q of %q", p.Basename, p.Filename)
		}
		// The shortcut for origin-form targets must agree with the URL parser.
		if strings.HasPrefix(uri, "/") && !strings.Contains(uri, "#") {
			u, err := url.ParseRequestURI(uri)
			if p.URIError != (err != nil) {
				t.Errorf("%q: URIError %v, parser says %v", uri, p.URIError, err)
			}
			if err == nil && (u.Path != p.Filename || u.RawQuery != p.QueryString) {
				t.Errorf("%q: %q %q, want %q %q", uri, p.Filename, p.QueryString, u.Path, u.RawQuery)
			}
		}
		if strings.Trim(cookie, " \t;=\x00") == "" {
			return
		}
		for _, c := range p.Cookies {
			if !strings.Contains(cookie, c.Name) || !strings.Contains(cookie, c.Value) {
				t.Errorf("cookie %q is not in %q", c, cookie)
			}
		}
	})
}

func FuzzJSON(f *testing.F) {
	seeds(f, "JSON", func(v *vector) { f.Add(string(v.Body)) })
	f.Fuzz(func(t *testing.T, s string) {
		p := parseAs("JSON", "", s, Limits{})
		if s == "" || strings.Contains(p.BodyError, errJSONBudget) || strings.Contains(p.BodyError, errJSONDepth) || p.ArgsLimit {
			return
		}
		if valid := json.Valid([]byte(s)); valid != (p.BodyError == "") {
			t.Fatalf("%q: valid %v, body error %q", s, valid, p.BodyError)
		} else if !valid {
			return
		}
		// Every string in the document must be there.
		values := map[string]bool{}
		for _, a := range p.ArgsPost {
			values[strings.ToValidUTF8(a.Value, "\ufffd")] = true
		}
		dec := json.NewDecoder(strings.NewReader(s))
		var doc any
		if err := dec.Decode(&doc); err != nil {
			return
		}
		var walk func(any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				// encoding/json writes one U+FFFD per invalid byte, ToValidUTF8 one per run.
				if v != "" && !strings.Contains(v, "\ufffd") && !values[v] {
					t.Errorf("%q: %q is missing", s, v)
				}
			case []any:
				for _, e := range v {
					walk(e)
				}
			case map[string]any:
				for _, e := range v {
					walk(e)
				}
			}
		}
		walk(doc)
	})
}

func FuzzXML(f *testing.F) {
	seeds(f, "XML", func(v *vector) { f.Add(string(v.Body)) })
	f.Fuzz(func(t *testing.T, s string) {
		p := parseAs("XML", "", s, Limits{})
		if s == "" || p.ArgsLimit {
			return
		}
		// encoding/xml in the mode that Coraza uses. It accepts more documents than we do.
		dec := xml.NewDecoder(strings.NewReader(s))
		dec.Strict = false
		dec.AutoClose = xml.HTMLAutoClose
		dec.Entity = xml.HTMLEntity
		var attrs, texts []string
		var failed error
		for {
			tok, err := dec.Token()
			if tok == nil {
				if err != io.EOF {
					failed = err
				}
				break
			}
			switch tok := tok.(type) {
			case xml.StartElement:
				for _, a := range tok.Attr {
					attrs = append(attrs, a.Value)
				}
			case xml.CharData:
				if v := strings.TrimSpace(string(tok)); v != "" {
					texts = append(texts, v)
				}
			}
		}
		if failed != nil {
			if p.BodyError == "" {
				t.Errorf("%q: no body error, decoder says %v", s, failed)
			}
			return
		}
		if strings.Contains(p.BodyError, errXMLDecl) || strings.Contains(p.BodyError, errXMLDepth) {
			return
		}
		if got := fieldValues(p.XMLAttrs); len(got) < len(attrs) || !equalText(got[:len(attrs)], attrs) {
			t.Errorf("%q: attributes %q, want %q", s, got, attrs)
		}
		// Our list has additional readings in between.
		got := fieldValues(p.XMLText)
		for _, want := range texts {
			i := slices.Index(got, text(want))
			if i < 0 {
				t.Fatalf("%q: text %q, want %q", s, fieldValues(p.XMLText), texts)
			}
			got = got[i+1:]
		}
	})
}

func equalText(a []text, b []string) bool {
	return slices.EqualFunc(a, b, func(x text, y string) bool { return string(x) == y })
}

func FuzzMultipart(f *testing.F) {
	seeds(f, "MULTIPART", func(v *vector) {
		for _, h := range v.Headers {
			f.Add(string(h[1]), string(v.Body))
		}
	})
	f.Fuzz(func(t *testing.T, contentType, body string) {
		p := parseAs("MULTIPART", contentType, body, Limits{})
		if body == "" || p.BodyError != "" || p.MultipartStrict != "" {
			return
		}
		// A body without complaints must be what mime/multipart reads.
		r := &httpHeader{contentType}
		form, err := r.reader(body).ReadForm(1 << 30)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		defer form.RemoveAll()
		n := 0
		for name, values := range form.Value {
			for _, v := range values {
				n++
				if !slices.Contains(p.ArgsPost, Field{name, v, FromMultipart}) {
					t.Errorf("%q: field %q=%q is missing in %q", body, name, v, p.ArgsPost)
				}
			}
		}
		for name, fs := range form.File {
			for range fs {
				n++
				if !slices.ContainsFunc(p.Files, func(f Field) bool { return f.Name == name }) {
					t.Errorf("%q: file %q is missing in %q", body, name, p.Files)
				}
			}
		}
	})
}

type httpHeader struct{ contentType string }

func (h httpHeader) reader(body string) *multipart.Reader {
	p := splitParams(h.contentType)
	b, _ := p.get("boundary")
	return multipart.NewReader(strings.NewReader(body), unquote(b))
}

// The short way through a Content-Disposition header must give what the long one does.
func FuzzDisposition(f *testing.F) {
	seeds(f, "MULTIPART", func(v *vector) {
		for _, h := range v.Want.PartHeads {
			if s, ok := strings.CutPrefix(string(h[1]), "Content-Disposition: "); ok {
				f.Add(s)
			}
		}
	})
	f.Fuzz(func(t *testing.T, s string) {
		if strings.ContainsAny(s, "\r\n") {
			return // cannot be in a header value
		}
		full := fullDisposition(s)
		if short, ok := simpleDisposition(s); ok && !reflect.DeepEqual(short, full) {
			t.Errorf("%q: %+v, want %+v", s, short, full)
		}
	})
}

func FuzzForm(f *testing.F) {
	seeds(f, "URLENCODED", func(v *vector) { f.Add(string(v.Body)) })
	f.Fuzz(func(t *testing.T, s string) {
		p := parseAs("URLENCODED", "", s, Limits{})
		if strings.Contains(s, ";") || p.ArgsLimit {
			return // net/url refuses semicolons
		}
		want, err := url.ParseQuery(s)
		if err != nil {
			return
		}
		n := 0
		for name, values := range want {
			for _, v := range values {
				n++
				if !slices.Contains(p.ArgsPost, Field{name, v, FromForm}) {
					t.Errorf("%q: %q=%q is missing in %q", s, name, v, p.ArgsPost)
				}
			}
		}
		if n != len(p.ArgsPost) {
			t.Errorf("%q: %d fields, want %d", s, len(p.ArgsPost), n)
		}
	})
}
