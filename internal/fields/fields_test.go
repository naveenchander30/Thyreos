package fields

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

func post(contentType, body string) *httpmsg.Request {
	return &httpmsg.Request{Method: "POST", URI: "/", Proto: "HTTP/1.1", Body: []byte(body),
		Headers: []httpmsg.Header{{Name: "Content-Type", Value: contentType}}}
}

func parseAs(processor, contentType, body string, lim Limits) *Parsed {
	r := post(contentType, body)
	p := ParseHead(r, lim)
	if processor != "" {
		p.BodyProcessor = processor
	}
	ParseBody(p, r, lim, false)
	return p
}

func TestMessageOrderAndOrigin(t *testing.T) {
	r := post("application/x-www-form-urlencoded", "z=1&a=2&z=3")
	r.URI = "/?b=1&a=2&B=3"
	r.Headers = append(r.Headers, httpmsg.Header{Name: "COOKIE", Value: "y=1; x=2"})
	p := ParseHead(r, Limits{})
	ParseBody(p, r, Limits{}, false)
	for _, tt := range []struct {
		name      string
		got, want []Field
	}{
		{"query", p.ArgsGet, []Field{{"b", "1", FromQuery}, {"a", "2", FromQuery}, {"B", "3", FromQuery}}},
		{"form", p.ArgsPost, []Field{{"z", "1", FromForm}, {"a", "2", FromForm}, {"z", "3", FromForm}}},
		{"cookies", p.Cookies, []Field{{"y", "1", FromCookie}, {"x", "2", FromCookie}}},
		{"headers", p.Headers, []Field{{"content-type", "application/x-www-form-urlencoded", FromHeader}, {"cookie", "y=1; x=2", FromHeader}}},
		{"json", parseAs("JSON", "", `{"b":[true,{"a":null}],"a":1}`, Limits{}).ArgsPost, []Field{
			{"json.b.0", "true", FromJSON}, {"json.b.1.a", "", FromJSON}, {"json.b", "2", FromJSON}, {"json.a", "1", FromJSON}}},
	} {
		if !slices.Equal(tt.got, tt.want) {
			t.Errorf("%s:\n got  %q\n want %q", tt.name, tt.got, tt.want)
		}
	}
}

// Where we differ from Coraza on purpose, because it would hide text from the rules.
func TestNothingHidden(t *testing.T) {
	for _, tt := range []struct {
		name, processor, body, want string
		wantError                   bool
	}{
		{"escape behind half a surrogate pair", "JSON", `{"a":"\ud800\u003cscript>"}`, "\ufffd<script>", false},
		{"text behind an invalid escape", "JSON", `{"a":"\x<script>"}`, `\x<script>`, true},
		{"text behind a control character", "JSON", "{\"a\":\"\\n\x01<script>\"}", "\n\x01<script>", true},
		{"string without end", "JSON", `{"a":"<script>`, "<script>", true},
		{"document behind the document", "JSON", `{"a":1}{"b":"<script>"}`, "<script>", true},
		{"both duplicates", "JSON", `{"a":"<script>","a":1}`, "<script>", false},
		{"text before an XML error", "XML", `<a>id;<b></c>`, "id;", true},
		{"undeclared entity", "XML", `<a>x&foo;id</a>`, "x&foo;id", true},
	} {
		p := parseAs(tt.processor, "", tt.body, Limits{})
		all := slices.Concat(p.ArgsPost, p.XMLText)
		if !slices.ContainsFunc(all, func(f Field) bool { return f.Value == tt.want }) {
			t.Errorf("%s: %q is not in %q", tt.name, tt.want, all)
		}
		if got := p.BodyError != ""; got != tt.wantError {
			t.Errorf("%s: body error %q, want one: %v", tt.name, p.BodyError, tt.wantError)
		}
	}
}

func TestMultipartStrictReasons(t *testing.T) {
	const ct = "multipart/form-data; boundary=b"
	long := strings.Repeat("x", 5000)
	for _, tt := range []struct{ name, body, want string }{
		{"clean", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n", ""},
		{"long line in front", long + "\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n", "text before the first boundary"},
		{"long line behind", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n\r\n" + long, "text after the closing boundary"},
		{"no end", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx", errPartEOF},
		{"no headers end", "--b\r\nContent-Disposition: form-data; name=\"a\"", errPartEOF},
	} {
		p := parseAs("", ct, tt.body, Limits{})
		if p.MultipartStrict != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, p.MultipartStrict, tt.want)
		}
	}
}

func TestParseResponse(t *testing.T) {
	body := strings.Repeat("x", 100)
	types := []string{"text/html", "text/plain"}
	for _, tt := range []struct {
		name    string
		headers []httpmsg.Header
		want    int
	}{
		{"listed", []httpmsg.Header{{Name: "Content-Type", Value: "text/html"}}, 10},
		{"parameters and case", []httpmsg.Header{{Name: "content-type", Value: " Text/HTML ; charset=x"}}, 10},
		{"other type", []httpmsg.Header{{Name: "Content-Type", Value: "text/html2"}}, 0},
		{"parent type", []httpmsg.Header{{Name: "Content-Type", Value: "text"}}, 0},
		{"none", nil, 0},
		{"second header", []httpmsg.Header{{Name: "Content-Type", Value: "image/png"}, {Name: "Content-Type", Value: "text/plain"}}, 10},
	} {
		p := &Parsed{RespBody: "old"}
		ParseResponse(p, &httpmsg.Response{Status: 404, Proto: "HTTP/2.0", Headers: tt.headers, Body: []byte(body)}, Limits{MaxRespBody: 10}, types)
		if len(p.RespBody) != tt.want || p.Status != 404 || p.RespProtocol != "HTTP/2.0" || len(p.RespHeaders) != len(tt.headers) {
			t.Errorf("%s: %+v", tt.name, p)
		}
		for _, h := range p.RespHeaders {
			if h.Name != "content-type" {
				t.Errorf("%s: header name %q", tt.name, h.Name)
			}
		}
	}
}

func TestRepeatedHeaders(t *testing.T) {
	r := &httpmsg.Request{Headers: []httpmsg.Header{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}, {Name: "a", Value: "3"}, {Name: "A", Value: "4"}}}
	want := []Field{{"a", "1, 3, 4", FromHeader}}
	if got := ParseHead(r, Limits{}).RepeatedHeaders(); !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	r.Headers = r.Headers[:2]
	if got := ParseHead(r, Limits{}).RepeatedHeaders(); got != nil {
		t.Errorf("got %q", got)
	}
}

// Bodies made to be expensive have to stay cheap. The limit is far above what they take, even on
// a busy machine with the race detector, but anything quadratic exceeds it.
func TestHostileBodies(t *testing.T) {
	const mb = 1 << 20
	multi := "multipart/form-data; boundary=b"
	fill := func(s string) string { return strings.Repeat(s, mb/len(s)) }
	for _, tt := range []struct{ name, processor, contentType, body string }{
		{"json open brackets", "JSON", "", fill("[")},
		{"json scalars", "JSON", "", "[" + fill("1,")},
		{"json empty arrays", "JSON", "", "[" + fill("[],")},
		{"json backslashes", "JSON", "", `["` + fill(`\`)},
		{"json quotes", "JSON", "", fill(`"`)},
		{"json long path", "JSON", "", `{"` + strings.Repeat("k", mb/2) + `":[` + strings.Repeat("1,", mb/4)},
		{"xml open tags", "XML", "", fill("<a>")},
		{"xml close tags", "XML", "", "<a>" + fill("</b>")},
		{"xml void tags", "XML", "", "<a>" + fill("<br>")},
		{"xml attributes", "XML", "", "<a" + fill(" b")},
		{"xml ampersands", "XML", "", "<a>" + fill("&") + "</a>"},
		{"xml comments", "XML", "", "<a>" + fill("x<!---->") + "</a>"},
		{"xml spaces", "XML", "", "<a>" + fill(" <!---->") + "</a>"},
		{"xml directives", "XML", "", "<!DOCTYPE a " + fill("<")},
		{"xml names", "XML", "", "<a>" + fill("<é/>")},
		{"multipart parts", "", multi, fill("--b\r\n\r\n\r\n")},
		{"multipart near boundaries", "", multi, "--b\r\n\r\n" + fill("\r\n--bx")},
		{"multipart headers", "", multi, "--b\r\n" + fill("a:\r\n")},
		{"multipart folded header", "", multi, "--b\r\na:" + fill("\r\n x")},
		{"multipart parameters", "", multi, "--b\r\nContent-Disposition: form-data" + fill("; a=b") + "\r\n\r\n"},
		{"multipart semicolons", "", multi, "--b\r\nContent-Disposition: form-data" + fill(";") + "\r\n\r\n"},
		{"form pairs", "", "application/x-www-form-urlencoded", fill("a&")},
		{"content type", "MULTIPART", "multipart/form-data" + fill("; a=b") + "; boundary=b", "--b"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now()
			p := parseAs(tt.processor, tt.contentType, tt.body, Limits{})
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("took %v", d)
			}
			if p.BodyError == "" && p.MultipartStrict == "" && !strings.HasPrefix(tt.name, "xml") {
				t.Error("not reported")
			}
			held := 0
			v := reflect.ValueOf(*p)
			for i := range v.NumField() {
				if fs, ok := v.Field(i).Interface().([]Field); ok {
					held += len(fs)
				}
			}
			if held > 25000 {
				t.Errorf("%d fields", held)
			}
		})
	}
}
