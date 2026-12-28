package main

import (
	"fmt"
	"strings"

	"github.com/naveenchander30/thyreos/bench/engine"
)

// reqCase is one kind of request the benchmark hands to an engine.
type reqCase struct {
	name   string
	req    engine.Request
	attack bool
}

func h(kv ...string) []engine.Header {
	var out []engine.Header
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, engine.Header{Name: kv[i], Value: kv[i+1]})
	}
	return out
}

// longStringJSON is a JSON body of about kb kilobytes holding one long benign string.
func longStringJSON(kb int) []byte {
	n := (kb*1024 - 14) / 23
	return []byte(`{"items":["` + strings.Repeat("alpha beta gamma delta ", n+1) + `"]}`)
}

// manyFieldsJSON is a JSON document with 180 small objects: 900 short values.
func manyFieldsJSON() []byte {
	var sb strings.Builder
	sb.WriteString(`{"orders":[`)
	for i := 0; i < 180; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":%d,"name":"alice smith","email":"alice%d@example.com","note":"prefers morning delivery","qty":%d}`, 1000+i, i, i%7+1)
	}
	sb.WriteString(`]}`)
	return []byte(sb.String())
}

func cases() []reqCase {
	browser := []string{
		"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language", "en-US,en;q=0.9",
		"Accept-Encoding", "gzip, deflate, br",
		"Referer", "https://shop.example.com/category/bags",
		"Cookie", "session=8f2b1c9e4d7a4f0b9c3e5a6d7f8091a2; theme=dark; cart=3",
	}
	post := func(name, uri string, body []byte, attack bool) reqCase {
		hs := append(h(browser...), h("Content-Type", "application/json", "Content-Length", fmt.Sprint(len(body)))...)
		return reqCase{name, engine.Request{Method: "POST", URI: uri, Host: "shop.example.com", ClientIP: "203.0.113.7", Headers: hs, Body: body}, attack}
	}
	get := func(name, uri string, hs []engine.Header, attack bool) reqCase {
		return reqCase{name, engine.Request{Method: "GET", URI: uri, Host: "shop.example.com", ClientIP: "203.0.113.7", Headers: hs}, attack}
	}
	many := manyFieldsJSON()
	return []reqCase{
		get("GET, three headers, no body", "/hello", h("User-Agent", "curl/8.11.1", "Accept", "*/*"), false),
		get("GET, browser headers + query string", "/search?q=laptop+bag&page=2&sort=price_asc", h(browser...), false),
		post("POST 2 KB JSON, one long string", "/api/items", longStringJSON(2), false),
		post("POST 64 KB JSON, one long string", "/api/items", longStringJSON(64), false),
		post(fmt.Sprintf("POST %d KB JSON, 900 short fields", len(many)/1024), "/api/orders", many, false),
		get("attack: SQL injection in query string", "/api/users?id=1%27%20OR%20%271%27%3D%271", h("User-Agent", "curl/8.11.1", "Accept", "*/*"), true),
		post("attack: <script> in JSON body", "/api/comment", []byte(`{"comment":"<script>alert(document.cookie)</script>"}`), true),
	}
}
