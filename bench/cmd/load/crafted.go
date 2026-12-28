package main

import (
	"fmt"
	"math/rand"
	"strings"
)

const mb = 1<<20 - 200 // just below the default limit for a body

func fill(s string, n int) string { return strings.Repeat(s, n/len(s)) }

// crafted returns requests chosen to be as expensive as possible to parse or to inspect.
func crafted() []message {
	const js, form, xml, mp = "application/json", "application/x-www-form-urlencoded", "application/xml", "multipart/form-data; boundary=b"
	rnd := rand.New(rand.NewSource(1))
	random := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		return string(b)
	}
	var out []message
	add := func(name, uri, kind, body string) {
		out = append(out, message{name: name, uri: uri, kind: kind, body: body})
	}

	for _, s := range []string{"a", " ", "' or ", "select ", "/*", "*/", "<a ", "<", "&#x", "%25", "../", "$(", "(", "\\\\", "\\n", "=", ";", "|", "--", "0x", "1e", "${", "{{", "http://", "a@", "data:", "union all ", "'", "`", "-", ".", "eval(", "a=b ", "<!--", "on a=", "\\u0000", "%u0041", "~", "@@", "éé"} {
		add(fmt.Sprintf("JSON text of %q", s), "/x", js, `{"a":"`+fill(s, mb)+`"}`)
	}
	add("JSON text, random letters", "/x", js, `{"a":"`+random("abcdefghijklmnopqrstuvwxyz ", mb)+`"}`)
	add("JSON text, random punctuation", "/x", js, `{"a":"`+random(`';<>()=-/* &|$`+"`abc01", mb)+`"}`)
	add("JSON text of all prefilter words", "/x", js, `{"a":"`+fill("script select union alert onerror cmd bash etc passwd php eval exec system wget curl ", mb)+`"}`)
	add("JSON 1,000 values of 1 KB", "/x", js, "["+strings.TrimSuffix(strings.Repeat(`"`+fill("select ' or <a ", 1024)+`",`, 1000), ",")+"]")
	add("JSON open brackets", "/x", js, fill("[", mb))
	add("JSON open objects", "/x", js, fill(`{"a":`, mb))
	add("JSON 1,000 levels, long names", "/x", js, strings.Repeat(`{"`+fill("k", 1000)+`":`, 1000)+"1"+strings.Repeat("}", 1000))
	add("JSON wide at 900 levels", "/x", js, strings.Repeat(`{"abcdefgh":`, 900)+"["+strings.TrimSuffix(fill("1,", 900<<10), ",")+"]"+strings.Repeat("}", 900))
	add("JSON many empty objects", "/x", js, "["+strings.TrimSuffix(fill("{},", mb), ",")+"]")

	add("form of &", "/x", form, fill("&", mb))
	add("form of a&", "/x", form, fill("a&", mb))
	add("form of %", "/x", form, "a="+fill("%", mb))
	add("form 999 values of 1 KB", "/x", form, strings.Repeat("a="+fill("%27+or+%3Ca+", 1024)+"&", 999))
	add("form 999 names of 1 KB", "/x", form, strings.Repeat(fill("%27+or+%3Ca+", 1024)+"&", 999))
	add("address of 1 MB", "/"+fill("a/../", mb), "", "")
	add("query of 1 MB", "/?a="+fill("%2527+or+", mb), "", "")

	add("multipart empty parts", "/x", mp, fill("--b\r\n\r\n", mb))
	add("multipart small parts", "/x", mp, fill("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n", mb))
	add("multipart near boundaries", "/x", mp, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"+fill("\r\n--c", mb))
	add("multipart one long header", "/x", mp, "--b\r\nContent-Disposition: form-data; name=\""+fill("\\\"", mb)+"\"\r\n\r\nx\r\n--b--\r\n")
	add("multipart many parameters", "/x", mp, "--b\r\nContent-Disposition: form-data"+fill(";a=b", mb)+"\r\n\r\nx\r\n--b--\r\n")
	add("multipart many header lines", "/x", mp, "--b\r\n"+fill("A: b\r\n", mb)+"\r\nx\r\n--b--\r\n")

	add("XML open tags", "/x", xml, fill("<a>", mb))
	add("XML <", "/x", xml, "<a>"+fill("<", mb))
	add("XML comments that never end", "/x", xml, "<a>"+fill("<!--", mb))
	add("XML many attributes", "/x", xml, "<a"+func() string {
		var b strings.Builder
		for i := 0; b.Len() < mb-20; i++ {
			fmt.Fprintf(&b, ` a%d="1"`, i)
		}
		return b.String()
	}()+"/>")
	add("XML entities", "/x", xml, "<a>"+fill("&lt;", mb)+"</a>")
	add("XML nested entity declarations", "/x", xml, `<!DOCTYPE a [<!ENTITY a "aaaaaaaaaa">`+fill(`<!ENTITY b "&a;&a;&a;">`, mb)+`]><a>&b;</a>`)
	add("XML many small texts", "/x", xml, "<a>"+fill("<b>' or </b>", mb)+"</a>")

	gql := func(name, q string) {
		add("GraphQL "+name, "/graphql", js, `{"query":"`+strings.ReplaceAll(q, `"`, `\"`)+`"}`)
	}
	gql("open braces", fill("{a", mb))
	gql("fields", "{"+fill("a ", mb)+"}")
	gql("aliases", "{"+fill("a:b ", mb)+"}")
	gql("list values", "{a(b:["+fill("[", mb)+")}")
	gql("small strings", "{a(b:["+fill(`"x" `, mb/2)+"])}")
	gql("block strings", "{a(b:["+fill(`"""x""" `, mb/2)+"])}")
	gql("comments", fill("#", mb))
	gql("operations", fill("query a{b} ", mb))
	gql("directives", "{a "+fill("@a ", mb)+"}")
	gql("spreads", "{"+fill("...a ", mb)+"} fragment a on B {c}")
	{
		var b strings.Builder
		b.WriteString("{...f0}")
		for i := range 5000 { // doubles at every step when expanded
			fmt.Fprintf(&b, " fragment f%d on A {a:b ...f%d ...f%d}", i, i+1, i+1)
		}
		b.WriteString(" fragment f5000 on A {a}")
		gql("fragments that double", b.String())
	}
	add("GraphQL batch", "/graphql", js, "["+strings.TrimSuffix(fill(`{"query":"{a}"},`, mb), ",")+"]")
	add("GraphQL variables", "/graphql", js, `{"query":"{a}","variables":[`+strings.TrimSuffix(fill(`"' or <a",`, mb/2), ",")+`]}`)

	header := func(name string, hs ...[]string) { out = append(out, message{name: name, uri: "/", headers: hs}) }
	header("one header of 900 KB", []string{"X-A", fill("' or <a ", 900<<10)})
	header("User-Agent of 900 KB", []string{"User-Agent", fill("' or <a ", 900<<10)})
	header("cookies", []string{"Cookie", fill("a=b;", 900<<10)})
	header("cookies without value", []string{"Cookie", fill(";", 900<<10)})
	header("content type with parameters", []string{"Content-Type", "text/plain" + fill(";a=b", 900<<10)})
	many := make([][]string, 20000)
	for i := range many {
		many[i] = []string{fmt.Sprint("X-", i), "' or <a "}
	}
	header("20,000 headers", many...)
	same := make([][]string, 20000)
	for i := range same {
		same[i] = []string{"X-Same", "' or <a "}
	}
	header("20,000 times the same header", same...)
	return out
}
