package fields

import (
	"strings"
	"testing"

	"github.com/naveenchander30/thyreos/internal/httpmsg"
)

func BenchmarkParse(b *testing.B) {
	browser := []httpmsg.Header{
		{Name: "Host", Value: "shop.example"}, {Name: "User-Agent", Value: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"},
		{Name: "Accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, {Name: "Accept-Language", Value: "en-US,en;q=0.5"},
		{Name: "Accept-Encoding", Value: "gzip, deflate, br"}, {Name: "Referer", Value: "https://shop.example/"},
		{Name: "Cookie", Value: "session=0123456789abcdef; theme=dark; lang=en"},
	}
	part := "--bnd\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nvalue\r\n"
	file := "--bnd\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" + strings.Repeat("0123456789abcde\n", 4096) + "\r\n"
	for _, bb := range []struct{ name, contentType, processor, body string }{
		{"get", "", "", ""},
		{"form", "application/x-www-form-urlencoded", "", "name=J%C3%BCrgen+Q&street=Main+Street+5&city=Berlin&zip=10115&note=" + strings.Repeat("plain", 50)},
		{"json", "application/json", "JSON", `{"items":[` + strings.Repeat(`{"id":12345,"name":"a product","tags":["red","blue"],"price":9.99},`, 50) + `{}],"total":3}`},
		{"xml", "text/xml", "XML", `<?xml version="1.0"?><order id="7">` + strings.Repeat(`<item sku="abc-1"><name>a product</name><price cur="EUR">9.99</price></item>`, 50) + `</order>`},
		{"multipart", "multipart/form-data; boundary=bnd", "", strings.Repeat(part, 10) + file + "--bnd--\r\n"},
	} {
		b.Run(bb.name, func(b *testing.B) {
			r := &httpmsg.Request{Method: "GET", URI: "/catalog/shoes?color=red&size=42&sort=price", Proto: "HTTP/1.1", Headers: browser, Body: []byte(bb.body)}
			if bb.contentType != "" {
				r.Headers = append(browser[:len(browser):len(browser)], httpmsg.Header{Name: "Content-Type", Value: bb.contentType})
			}
			b.SetBytes(int64(len(bb.body)))
			b.ReportAllocs()
			for b.Loop() {
				p := ParseHead(r, Limits{})
				if bb.processor != "" {
					p.BodyProcessor = bb.processor
				}
				ParseBody(p, r, Limits{}, false)
				if p.BodyError != "" || p.MultipartStrict != "" {
					b.Fatal(p.BodyError, p.MultipartStrict)
				}
			}
		})
	}
}
