package engine

import "testing"

// Whatever a client sends, the whole rule set must come to a verdict without a panic, and to
// the same verdict every time.
func FuzzBegin(f *testing.F) {
	e, err := crsEngine()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("GET", "/?a=1'or'1", "Cookie", "a=b; $Version=1", "", []byte(nil))
	f.Add("POST", "/", "X-A", "1", "application/json", []byte(`{"a":[1,"<script>"],"a":null}`))
	f.Add("POST", "/x.php#f", "Referer", "http://a/?b", "multipart/form-data; boundary=x", []byte("--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b.php\"\r\n\r\nc\r\n--x--\r\n"))
	f.Add("POST", "//%zz?&&=", "Host", "", "text/xml", []byte(`<a b="c">&lt;</a>`))
	f.Fuzz(func(t *testing.T, method, uri, name, value, contentType string, body []byte) {
		r := &Request{Method: method, URI: uri, Proto: "HTTP/1.1", RemoteAddr: "192.0.2.1", Body: body,
			Headers: []Header{{Name: name, Value: value}, {Name: "Content-Type", Value: contentType}}}
		tx, a := e.Begin(r)
		tx.InspectResponse(&Response{Status: 200, Headers: []Header{{Name: "Content-Type", Value: "text/html"}}, Body: body})
		tx.Close()
		tx, b := e.Begin(r)
		tx.Close()
		if a.Action != b.Action || a.Score != b.Score || a.Work.Used != b.Work.Used || len(a.Matches) != len(b.Matches) {
			t.Errorf("two verdicts for one request:\n%+v\n%+v", a, b)
		}
	})
}
