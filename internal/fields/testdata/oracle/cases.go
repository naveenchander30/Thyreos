package main

import (
	"fmt"
	"math/rand"
	"strings"
)

func handwritten() []vector {
	var out []vector
	add := func(name string, v vector) {
		if v.Method == "" {
			v.Method = "GET"
		}
		if v.URI == "" {
			v.URI = "/"
		}
		v.Proto = "HTTP/1.1"
		v.Name = fmt.Sprintf("%s-%d", name, len(out))
		out = append(out, v)
	}

	for _, u := range []text{
		"/", "/index.php", "/a/b/", "/a/b/c.php?x=1", "/a\\b\\c", "/a?", "?a=1", "", "*", "a/b",
		"//evil/x?y=1", "///x", "/a//b", "/%41%2fb%3f?c%3d=%26", "/%zz?a=%zz&b=%4&c=%", "/%", "/a%4?b",
		"/%u0041?a=%u0041", "/a+b?a+b=c+d", "/%00a?%00=%00", "/%25%34%31?a=%2541",
		"/?a", "/?a=", "/?=b", "/?=", "/?&&a=1&&b=2&", "/?a=1;b=2", "/?a=b=c", "/?a=1&a=2&A=3&b=0&a=4",
		"/?a.b=1&c d=2&e[f=3&g[h]=4&g.x[h.i]=5&[x]=6&%20lead=7&nul%00x=8&x+y=9",
		"/a#frag", "/a#frag?b=1", "/a?b=1#frag&c=2", "#", "#?a=1", "/#/../x", "a#b?c",
		"http://example.com", "http://example.com/", "http://example.com/a/b?c=d", "http://example.com?a=b",
		"HTTP://user:pw@example.com:80/a%20b?c%20d", "http:/admin?x=1", "http:admin?x=1", "http:", "http:?a=1",
		"http://[::1]/a", "http://[::1/a?b=1", "http://exa mple/a?b", "http://example.com:port/a%2fb?c=1",
		"http%3a//x/y?z", "1http://x/y?z=1", "://x/y", "ht+tp-1.x://h/p%zz?q=1", "http://h/p\x01?q=%41", "http://h\x7f",
		"/a b?c d=e f", "/a\tb?c\td", "/a\x00b?c=\x00", "/a\r\nb?x=1\r\n", "/\x7f", "/\xff\xfe?a=\xff%ff", "/é?ü=ö",
		"/a?b?c=d", "/a/..;/b?c", "/a%5cb", "/a/%2e%2e/", "/x/%2f", "/a?b#", "/%c0%af",
		"/?" + text(strings.Repeat("a=1&", 1005)), "/?" + text(strings.Repeat("a=1&", 1000)),
	} {
		add("uri", vector{URI: u})
	}
	for _, u := range []text{"example.com:443", "example.com", "", ":", "@", ":443", "/x?a=1", "example.com/a?b=c", "?a=1", "h:1/%zz?a=1", "a b:1", "http://x/y?z=1", "h%41:1"} {
		add("connect", vector{Method: "CONNECT", URI: u})
	}
	for _, u := range []text{"/?a=1&b=2&c=3&d=4&e=5", "/?a=1&b=2&c=3&d=4&e=5&", "/?a=1&b=2&c=3&d=4&e=5&f=6"} {
		add("limit", vector{URI: u, Small: true, Method: "POST", Body: "a&b&c&d&e", Headers: []pair{{"Content-Type", "application/x-www-form-urlencoded"}}})
		add("limit", vector{URI: u, Small: true, Method: "POST", Body: "a&b&c&d&e&&&f", Headers: []pair{{"Content-Type", "application/x-www-form-urlencoded"}}})
	}

	for _, c := range []text{
		"a=1", "a=1; b=2", "a=1;b=2;", " a = 1 ; b\t=\t2", "a", "a;b=1;;", "=x", "=", ";", "", "a=b=c", "a=1; a=2; A=3",
		"a=%41+b", "a= x", "a=  x y ", "a=\x01x", "a= x\x01y", "\x01=payload", "a\x0b=x", "$Version=1; a=\"q;z\"", "a=1, b=2",
		"a=\u00a0x\u00a0", "\u00a0a=x", "\u00a0a", "\u3000", "\u3000=\u3000", "a=\xa0x\x85", "a=\xffx\xff", "a=\u00a0 \x01x", "é=ü", "a=\u2003", "\x7fa\x7f=\x7fb\x7f",
	} {
		add("cookie", vector{Headers: []pair{{"Cookie", c}}})
	}
	add("cookie", vector{Headers: []pair{{"Cookie", "a=1"}, {"COOKIE", "b=2; a=3"}}})
	add("header", vector{Headers: []pair{{"Host", "x"}, {"X-A", " 1\t"}, {"x-a", "2"}, {"", "dropped"}, {"X-B", ""}, {"X-A", "\u00a03"}, {"Ünï", "\xff"}, {"User-Agent", "a b  c "}}})

	form := []pair{{"Content-Type", "application/x-www-form-urlencoded"}}
	for _, b := range []text{"a=1&b=2", "a=%41+b&%63+=d", "x", "&", "a=1&a=2", "a=1\r\n", "\x00\xff=%00", "%", "a[]=1&a.b=2", "a=1;b=2", "a=" + text(strings.Repeat("x", 9000)), "{\"a\":1}"} {
		add("form", vector{Method: "POST", Headers: form, Body: b})
		add("form", vector{Method: "POST", Headers: form, Body: b, Force: true})
		add("untyped", vector{Method: "POST", Body: b})
		add("untyped", vector{Method: "POST", Body: b, Force: true})
	}
	add("form", vector{Method: "POST", Headers: form, Body: text(strings.Repeat("a&", 1001))})
	add("empty", vector{Method: "POST", Headers: form, Force: true})
	add("empty", vector{Method: "POST", Force: true})
	add("raw", vector{Method: "POST", Headers: form, Body: "a=1&b", Processor: "RAW"})
	add("unknown", vector{Method: "POST", Headers: form, Body: "a=1&b", Processor: "NOSUCH"})
	for _, ct := range []text{"APPLICATION/X-WWW-FORM-URLENCODED; charset=x", " \t application/x-www-form-urlencoded", "\u00a0application/x-www-form-urlencoded", "application/x-www-form-urlencodedx", "text/plain", "application/json", "multipart/form-data", "multipart/mixed; boundary=b", "multipart/related; boundary=b", "text/xml"} {
		add("type", vector{Method: "POST", Headers: []pair{{"Content-Type", ct}}, Body: "a=1"})
		add("type", vector{Method: "POST", Headers: []pair{{"Content-Type", ct}}, Body: "a=1", Force: true})
		add("type", vector{Method: "POST", Headers: []pair{{"Content-Type", "text/plain"}, {"content-type", ct}}, Body: "a=1"})
		add("type", vector{Method: "POST", Headers: []pair{{"Content-Type", ct}, {"content-type", "text/plain"}}, Body: "a=1"})
	}

	for _, b := range jsonBodies {
		add("json", vector{Method: "POST", Headers: []pair{{"Content-Type", "application/json"}}, Body: b, Processor: "JSON"})
	}
	for _, b := range []text{`[1,2,3,4,5]`, `[1,2,3,4,5,6]`, `[1,2,3,4,5,{}]`, `[[1],[2],[3],[4],[5]]`, `[[[[1]]]]`, `[[[[[1]]]]]`, `{"a":{"b":{"c":{"d":1}}}}`, `{"a":1,"b":{"b":{"c":{"d":{}}}}}`, `{"a":[1,2,3,4,5,6]}`, `{"\u017f":1,"\u212a":2,"c":3,"d":4}`, `[{},{},{},{},{},{},[1]]`, `1`} {
		add("json-limit", vector{Method: "POST", Body: b, Processor: "JSON", Small: true, Force: true})
	}
	add("json-budget", vector{Method: "POST", Body: text(`{"` + strings.Repeat("k", 600) + `":[` + strings.Repeat("1,", 900) + `1]}`), Processor: "JSON"})
	for _, b := range xmlBodies {
		add("xml", vector{Method: "POST", Headers: []pair{{"Content-Type", "text/xml"}}, Body: b, Processor: "XML"})
	}
	for _, b := range []text{`<a b="1" c="2" d="3" e="4" f="5"/>`, `<a b="1" c="2" d="3" e="4" f="5" g="6"/>`, `<a>1<b>2</b>3<b>4</b>5</a>`, `<a>1<b>2</b>3<b>4</b>5<b>6</b></a>`, "<a b='\t' c='2' d='3' e='4'>5</a>"} {
		add("xml-limit", vector{Method: "POST", Body: b, Processor: "XML", Small: true})
	}
	for _, v := range multipartRequests() {
		add("multipart", v)
	}
	return out
}

var jsonBodies = []text{
	`{}`, `[]`, `{"a":1}`, `{"a":{"b":[1,2,{"c":"d"}]}}`, `[{"a":1},{"a":2}]`, `{"a":[]}`, `{"a":{}}`, `[[],{}]`, `[[1,2],[3]]`,
	`{"a":null,"b":true,"c":false,"d":-1.5e+10,"e":0,"f":1E5,"g":""}`, `"text"`, `12`, `null`, `true`, ` [ 1 , 2 ] `, "\t\r\n{\"a\" : \"b\"}\n",
	`{"a":1,"a":2,"A":3}`, `{"a.b":1,"a":{"b":2}}`, `{"":1,"":{"":2}}`, `{"a":"\"\\\/\b\f\n\r\t"}`, `{"a":"\u0041\u00e9\u20ac\ud83d\ude00"}`, `{"\u0061":"\u003cscript\u003e"}`,
	`{"a":"\ud800"}`, `{"a":"\ud800x"}`, `{"a":"\udc00\ud800"}`, `{"a":"\u0000"}`, `{"\u017fecret":1}`, `{"\u212aey":[1]}`, `{"a":"é"}`, "{\"a\":\"\xff\xfe\"}", `{"a":"b","c":["d","e"],"f":{"g":{"h":"i"}}}`,
	`{"a":1}x`, `{"a":1}{"b":2}`, `[1]2`, `{"a":1} "b"`, `1 2`, `"a""b"`, `{"a":1`, `{"a":[1,2`, `{"a"`, `{"a":`, `{"a":}`, `{"a" 1}`, `{a:1}`, `{'a':1}`, `{"a":1,}`, `[1,]`, `[,1]`, `[1 2]`, `[1,,2]`, `{"a":1 "b":2}`, `{"a"::1}`,
	`{"a":01}`, `{"a":+1}`, `{"a":.5}`, `{"a":1.}`, `{"a":1e}`, `{"a":-}`, `{"a":NaN}`, `{"a":Infinity}`, `{"a":nan}`, `{"a":nul}`, `{"a":True}`, `{"a":truex}`, `{"a":1x}`, `{"a":0x41}`,
	`]`, `}`, `:`, ``, ` `, `x`, `/*c*/{"a":1}`, `{"a":1/*c*/}`, "\ufeff{\"a\":1}", "\x01{\"a\":1}", "{\"a\":\"\x01\"}", "{\"a\":\"x\ny\"}", `{"a":[1}`, `[{"a":1]]`, `{"a":{"b":1]}`, `]{"a":1}`, "{\"a\":1\x00}",
	text(strings.Repeat("[", 1024) + strings.Repeat("]", 1024)), text(strings.Repeat("[", 1025) + strings.Repeat("]", 1025)), text(strings.Repeat(`{"a":`, 300) + "1" + strings.Repeat("}", 300)),
	"[" + text(strings.Repeat("1,", 999)) + "1]", "[" + text(strings.Repeat("1,", 1000)) + "1]",
}

var xmlBodies = []text{
	`<a>b</a>`, `<?xml version="1.0"?><a><b c="d">e</b></a>`, `<a b="1" c='2'>x<d/>y</a>`, `<a> x <b> y </b> z </a>`, `<a>pre<b>mid</b>post</a>`, `<a>one<!-- c -->two</a>`, `<a>on<![CDATA[<e&>]]>two</a>`, `<a><![CDATA[]]>x<![CDATA[]]></a>`, `<a><![CDATA[ x ]]></a>`,
	`<a>&lt;b&gt;&amp;&apos;&quot;&#65;&#x42;</a>`, `<a b="&lt;&#10;x"/>`, "<a b='x\ty\r\nz'/>", "<a b='x\ry' c='\n'/>", "<a>\r\n;id\r\n</a>", "<a>\n;id</a>", "<a>x\r\ny\rz</a>", `<a>&nbsp;</a>`, `<a>&foo;</a>`, `<a>&foo</a>`, `<a>a & b</a>`, `<a>&#xD800;</a>`, `<a>&#0;</a>`, `<a>&#x110000;</a>`, `<a>&#99999999999999999999999;</a>`, `<a>&#;</a>`, `<a>&#X41;</a>`, `<a b="&foo;"/>`,
	`<!DOCTYPE a><a>x</a>`, `<!DOCTYPE a SYSTEM "http://x/y.dtd"><a>x</a>`, `<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>`, `<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><a>x</a>`, `<!DOCTYPE a <!-- [ --> ><a>x</a>`, `<!DOCTYPE "a>b"><a>x</a>`, `<!><a>x</a>>`, `<!DOCTYPE a`,
	`<?xml version="1.1"?><a>x</a>`, `<?xml version="1.0" encoding="utf-7"?><a>x</a>`, `<?xml version="1.0" encoding = "UTF-8" standalone='yes'?><a>x</a>`, `<?xml version="1.0" encoding = 'utf-16'?><a>x</a>`, `<?xml junk?><a>x</a>`, `<?php echo 1; ?><a>x</a>`, `<a><?pi x?>y</a>`, `<a>x<?pi?>y</a>`, `<?xml?><a/>`, `<? x?><a/>`,
	`<a b>x</a>`, `<a b=c d=e-1:f>x</a>`, `<a b=c.d>x</a>`, `<a b=c/>`, `<a b= >x</a>`, `<a b=/x>`, `<br>x`, `<p>a<br>b</p>`, `<p>a<br/>b</p>`, `<p>a<BR></BR>b</p>`, `<p>a<br></BR>b</p>`, `<p><img src="x" onerror=alert>y</p>`, `<a><b>x</a>`, `<a>x</b></a>`, `<a>x</a></a>`, `<x:a xmlns:x="u" x:b="v">w</x:a>`, `<x:a>w</y:a>`, `<x:a>w</a>`, `<a:b:c/>`, `<:a/>`, `<a:/>`, `<é ü="ö">ä</é>`, "<\u00d7/>", `<1a/>`, `<-a/>`, `<a.b-c_1/>`, `< a/>`,
	`<a>x`, `<a`, `<a b`, `<a b=`, `<a b="`, `<`, `</a>`, `<a></a`, `<a></a x>`, `<a></a >`, `<a/ >`, `<a b="<"/>`, `<a b=">"/>`, `<a>]]></a>`, `<a b="]]>"/>`, `<a>]]&gt;</a>`, `<!-- a -- b --><a/>`, `<!--><a/>-->`, `<!---><a/>-->`, `<!-- x ---><a/>`, `<!-x><a/>`, `<!--`, `<![CDATA[x]]>`, `<![CDAT[x]]><a/>`, `<a><![CDATA[x</a>`,
	`x<a>y</a>`, `<a>y</a>x`, `<a/><b/>`, "\ufeff<a>x</a>", ` <a>x</a> `, `just text`, ` `, `{"a":1}`, "<a>\x01</a>", "<a>\xff</a>", "<a b='\xff'/>", "<a>\uffff</a>", "<a>\u00a0x\u00a0</a>", "<a>ev<b/>al</a>", "<a>ev <b/>al</a>", "<a>ev<b/></a>", "<a>\n\nev<b/>al\n</a>", `<a>x<b>x</b>x</a>`, `<a><b>1</b><b>2</b></a>`,
	text(strings.Repeat("<a>", 1024) + strings.Repeat("</a>", 1024)), text(strings.Repeat("<a>", 1025) + strings.Repeat("</a>", 1025)), "<a>" + text(strings.Repeat("<b>1</b>", 1000)) + "</a>", "<a>" + text(strings.Repeat("<b>1</b>", 1001)) + "</a>", "<a" + text(strings.Repeat(" b", 1001)) + "/>",
	`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><q>SELECT 1</q></soap:Body></soap:Envelope>`,
}

func multipartRequests() []vector {
	var out []vector
	add := func(ct, body string) {
		out = append(out, vector{Method: "POST", Headers: []pair{{"Content-Type", text(ct)}}, Body: text(body)})
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	const ct = "multipart/form-data; boundary=b"

	for _, d := range []string{
		`form-data; name="a"`, `form-data; name="a"; filename="f.txt"`, `form-data; name=a; filename=f.txt`, `form-data`, `form-data; name=""`, `form-data; filename="f"`, `form-data; name="a"; filename=""`, `Form-Data; Name="a"; FileName="f"`, `attachment; name="a"`, `attachment; name="a"; filename="f"`, `file; name="a"`, ``,
		`form-data; name="a;b"; filename="c;d"`, `form-data; name="a\"b"; filename="c\"d"`, `form-data; name="a\\"; filename="c"`, `form-data; name="a"; filename="c\\"`, `form-data; name="a\b"`, `form-data; name="a"; filename="C:\dev\x.php"`, `form-data; name="a"; filename="x.p\hp"`, `form-data; name="a"; filename="x\(y"`, `form-data; name="a'b"; filename="c'd"`, `form-data; name='a'; filename='f'`, `form-data; name=a'b`,
		`form-data; name="a"; name="b"`, `form-data; name="a"; name="a"`, `form-data; name="a"; filename="x"; filename="y"`, `form-data; name="a"; x="y"`, `form-data;name="a";filename="f"`, `form-data; name="a" ; filename="f"`, `form-data; name = "a"; filename="f"`, `form-data; name= "a"`, `form-data; name="a"; filename="f";`, `form-data; name="a";`, `form-data; name="a"x`, `form-data; name="a`, `form-data name="a"`, `form-data;  name="a"; filename= "f"`, "form-data; name=\"a\";\tfilename=\"f\"", "form-data; name=\u00a0\"a\"",
		`form-data; name="a"; filename*=utf-8''x%2ephp`, `form-data; name="a"; filename="d.txt"; filename*=utf-8''x%2ephp`, `form-data; name="a"; filename*=UTF-8'en'x.php; filename="d.txt"`, `form-data; name="a"; filename="d.txt"; filename*=iso-8859-1''x%e9.php`, `form-data; name="a"; filename="d.txt"; filename*=iso-8859-1''x%85.php`, `form-data; name="a"; filename="d.txt"; filename*=us-ascii''x%e9`, `form-data; name="a"; filename="d.txt"; filename*=utf-16''x%00`, `form-data; name="a"; filename="d.txt"; filename*="utf-8''x.php"`, `form-data; name="a"; filename="d.txt"; filename*=x.php`, `form-data; name="a"; filename="d.txt"; filename*=utf-8''`, `form-data; name="a"; filename="d.txt"; filename*=koi8-r''`, `form-data; name="a"; filename="d.txt"; filename*=utf-8''%zz`, `form-data; name="a"; filename="d.txt"; filename*=utf-8''d.txt`, `form-data; name="a"; filename=""; filename*=utf-8''x.php`, `form-data; name="a"; filename*=utf-8''`, `form-data; name*=utf-8''n%41`, `form-data; name="a"; name*=utf-8''b`,
		`form-data; name="a"; filename*0="x"; filename*1=".php"`, `form-data; name="a"; filename="d.txt"; filename*0="x"; filename*1=".php"`, `form-data; name="a"; filename="d.txt"; filename*0*=utf-8''x%2e; filename*1*=php`, `form-data; name="a"; filename="d.txt"; filename*0*=koi8-r''x`, `form-data; name="a"; filename="d.txt"; filename*=utf-8''y; filename*0="x"`, `form-data; name="a"; filename="d.txt"; filename*0*=utf-8''`,
		`form-data; name="=?utf-8?q?x?="`, `form-data; name="a"; filename="=?utf-8?b?eA==?="`, `form-data; name="a"; filename="=\?utf-8?q?x?\="`, `form-data; name={a}`, `form-data; name=a*; filename=f{`, "form-data; name=\"\xff\"", "form-data; name=\"é\"; filename=\"ü.txt\"", `form-data; name="_charset_"`, `form-data; name="a.b[c]"; filename="f"`, "form-data; name=\"a\tb\"", `form-data; name="a"; filename="a/b\c"`, `x/y; name="a"`, `form-data; name="a"; filename=a b`, `form-data; name="a"; filename="\"`,
	} {
		add(ct, "--b\r\nContent-Disposition: "+d+"\r\n\r\nvalue\r\n--b--\r\n")
	}

	one := func(headers string) string {
		return crlf("--b\nContent-Disposition: form-data; name=\"a\"\n" + headers + "\nvalue\n--b--\n")
	}
	for _, h := range []string{
		"", "Content-Type: text/plain\n", "content-type:text/plain; charset=utf-7\n", "CONTENT-TYPE:  \ttext/plain  \n", "Content-Type: text/plain\nContent-Type: text/html\n", "Content-Disposition: form-data; name=\"z\"\n",
		"Content-Type: multipart/mixed; boundary=c\n", "Content-Type: multipart/mixed\n", "Content-Transfer-Encoding: base64\n", "Content-Transfer-Encoding: 8bit\n", "Content-Transfer-Encoding: quoted-printable\n", "X-A: 1\nX-B: 2\n", "X-A:\n", "X-A\n", ": x\n", "X A: 1\n", "X-A : 1\n", "X-A: 1\n folded\n", "X-A: 1\n\tfolded\n  more\nX-B: 2\n", "X-A: 1\n \n", "X(A): 1\n", "X-A: \x01\n", "X-A: \xff\n", "X-\xff: 1\n", "x-aBC-dEF: Y\n", "X-Long: " + strings.Repeat("x", 4100) + "\n", "X-A: a: b\n", "X-A: 1\r\n",
	} {
		add(ct, one(h))
	}
	add(ct, "--b\r\n Content-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--")
	add(ct, "--b\r\n\r\nx\r\n--b--")
	add(ct, "--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=3Cscript=3E=\r\nx=zz\r\n--b--")

	part := "--b\nContent-Disposition: form-data; name=\"a\"\n\none\n"
	file := "--b\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\nContent-Type: text/plain\n\nfile\n"
	for _, b := range []string{
		part + "--b--\n", part + "--b--", part + part + file + "--b--\n", part, part + "--b", part + "--b\n", part + "--b-", part + "--b-\n", part + "--b--x\n", part + "--b--  \t\n", part + "--b--" + strings.Repeat(" ", 70) + "\n", part + "--b  \n" + part[4:] + "--b--\n", part + "--bx\n" + part + "--b--\n", part + "x--b\n" + part + "--b--\n", part + " --b\n" + part + "--b--\n",
		"preamble\n" + part + "--b--\n", "\n\n" + part + "--b--\n", part + "--b--\nepilogue\n", part + "--b--\n\n", part + "--b--\n" + part + "--b--\n", "--b--\n", "--b--", "", "nothing", "\n", "--b\n", "--b", "--b\nContent-Disposition: form-data; name=\"a\"", "--b\nContent-Disposition: form-data; name=\"a\"\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\n--b--\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\n\n--b--\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\n--bx\n--b--\n", "--b\n\n--b\n\n--b--\n",
		"--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n\n\n--b--\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n--", "--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\n-", file + "--b--", file, file + file + file + part + "--b--\n", part + "\f--b\n" + part + "--b--\n", "--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n--b---\n--b--\n",
	} {
		add(ct, b)
		add(ct, crlf(b))
		out = append(out, vector{Method: "POST", Headers: []pair{{"Content-Type", ct}}, Body: text(crlf(b)), Small: true})
	}
	add(ct, crlf(part)+"--b--\n")
	add(ct, crlf(part)+strings.ReplaceAll(part, "one", "two")+"--b--\n")
	add(ct, part+crlf(part)+"--b--\r\n")
	add(ct, "--b\r\nContent-Disposition: form-data; name=\"a\"\n\r\nx\r\n--b--\r\n")
	add(ct, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\ny\n--b\nz\r\n--b--\r\n")
	add(ct, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b--\r\n")
	add(ct, strings.Repeat("\n", 3)+strings.Repeat(crlf(part), 6)+"--b--\r\n")
	add(ct, strings.Repeat(crlf(part), 1001)+"--b--\r\n")
	add(ct, strings.Repeat(crlf(file), 101)+crlf(part)+"--b--\r\n")
	add(ct, "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n"+strings.Repeat("--bin\r\n\x00\xff\n", 900)+"\r\n--b--\r\n")
	out = append(out, vector{Method: "POST", Headers: []pair{{"Content-Type", ct}}, Body: text(strings.Repeat(crlf(part), 6) + "--b--\r\n"), Small: true})

	for _, t := range []string{
		`multipart/form-data; boundary="b"`, `multipart/form-data; boundary=b; charset=x`, `multipart/form-data; Boundary=b`, `multipart/form-data;boundary=b`, `multipart/form-data`, `multipart/form-data; boundary=`, `multipart/form-data; boundary=""`, `multipart/form-data; boundary=b; boundary=c`, `multipart/form-data; boundary=b; boundary=b`, `multipart/form-data; boundary*=utf-8''b`, `multipart/form-data; boundary*0=b`, `multipart/form-data; boundary="b\\"`, `multipart/form-data; boundary='b'`, `multipart/form-data; boundary=b c`, `multipart/form-data; boundary="b "`, `multipart/form-data; x=boundary=c; boundary=b`, `multipart/form-data; x="boundary=c"; boundary=b`, `multipart/form-data; xboundary=c; boundary=b`, `multipart/form-data, boundary=b`, `multipart/form-data; boundary=b,c`, `MULTIPART/FORM-DATA; BOUNDARY=b`, `multipart/mixed; boundary=b`, `multipart/form-data; boundary = b`, `multipart/form-data; boundary=b;`, `multipart/form-datax; boundary=b`, `multipart/form-data; boundary=é`, `multipart/form-data; BOUNDARY="b" `,
	} {
		add(t, crlf(part)+"--b--\r\n")
	}
	add(`multipart/form-data; boundary=b'c`, strings.ReplaceAll(crlf(part)+"--b--\r\n", "--b", "--b'c"))
	add(`multipart/form-data; boundary="b c"`, strings.ReplaceAll(crlf(part)+"--b--\r\n", "--b", "--b c"))
	out = append(out, vector{Method: "POST", Headers: form("text/plain"), Body: text(crlf(part) + "--b--"), Processor: "MULTIPART"})
	out = append(out, vector{Method: "POST", Body: text(crlf(part) + "--b--"), Processor: "MULTIPART"})
	return out
}

func form(ct text) []pair { return []pair{{"Content-Type", ct}} }

// tokens are what mutated inserts: the bytes that mean something to some parser.
var tokens = strings.Split("\r|\n|\r\n| |\t|\x00|\x01|\x0b|\x0c|\x7f|\x85|\xa0|\u00a0|\xff|é|\"|'|\\|\\\"|\\\\|;|; |,|=|:|&|&amp;|&#x41;|&#10;|&x;|#|?|/|//|%|%4|%41|%0a|+|{|}|[|]|<|>|</|/>|<b>|</b>|<b/>|<br>|<!--|-->|--|<![CDATA[|]]>|<?|?>|<!|\\u0041|\\ud83d\\ude00|\\n|0|1|-|.|e|null|true|--b|--b--|\r\n--b\r\n|\n--b\n|\r\n--b--|\r\n\r\n|\n\n|filename=|filename*=|filename*0=|name=|utf-8''|=?|?=|*|Content-Type: x\r\n|a|b|A|http:|boundary|@", "|")

func mutated(rnd *rand.Rand, from []vector) vector {
	v := from[rnd.Intn(len(from))]
	for len(v.Body)+len(v.URI) > 1500 {
		v = from[rnd.Intn(len(from))]
	}
	v.Headers = append([]pair(nil), v.Headers...)
	for n := 1 + rnd.Intn(4); n > 0; n-- {
		target := &v.Body
		if *target == "" || rnd.Intn(8) == 0 {
			target = &v.URI
			if len(v.Headers) > 0 && rnd.Intn(2) == 0 {
				target = &v.Headers[rnd.Intn(len(v.Headers))][1]
			}
		}
		s := string(*target)
		i := rnd.Intn(len(s) + 1)
		j := i + rnd.Intn(min(len(s)-i, 6)+1)
		switch rnd.Intn(5) {
		case 0: // delete
			s = s[:i] + s[j:]
		case 1: // repeat
			s = s[:j] + s[i:]
		case 2: // replace
			s = s[:i] + tokens[rnd.Intn(len(tokens))] + s[j:]
		default:
			s = s[:i] + tokens[rnd.Intn(len(tokens))] + s[i:]
		}
		*target = text(s)
	}
	return v
}
