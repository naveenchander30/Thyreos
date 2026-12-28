// attack tries to get attacks past the WAF, and ordinary requests stopped by it.
//
// It is the client and also the application behind Traefik, so it knows what really arrived: a
// status code alone cannot tell a blocked attack from one the application refused.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type probe struct {
	Group, Name string
	raw         string // %ID% and %HOST% are filled in; bare \n becomes \r\n in the head only
	body        string
	ordinary    bool
	tunnel      bool   // an attack only if a tunnel opens; without it this is an ordinary request
	knownMiss   string // why this one is expected to be judged wrongly
}

type result struct {
	Group   string `json:"group"`
	Name    string `json:"name"`
	Status  int    `json:"status"` // 0: the connection was closed without an answer
	Reached bool   `json:"reached_app"`
	Tunnel  bool   `json:"tunnel,omitempty"`
	Known   string `json:"known_miss,omitempty"`
}

// app is the application: it notes every request that reaches it, and agrees to any upgrade, as a
// careless backend would.
type app struct {
	mu   sync.Mutex
	seen map[string]bool
	tun  map[string]bool
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Probe")
	a.mu.Lock()
	a.seen[id] = true
	a.mu.Unlock()
	if r.Header.Get("Upgrade") != "" {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", r.Header.Get("Upgrade"))
		_ = rw.Flush()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		line, _ := rw.ReadString('\n')
		if strings.HasPrefix(line, "TUNNEL") {
			a.mu.Lock()
			a.tun[id] = true
			a.mu.Unlock()
			_, _ = io.WriteString(conn, "PWNED\n")
		}
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	_, _ = io.WriteString(w, "ok\n")
}

func main() {
	target := flag.String("target", "127.0.0.1:18090", "the guarded entry point")
	upstream := flag.String("app", "127.0.0.1:19001", "where the application listens")
	out := flag.String("out", "", "write all results as JSON")
	flag.Parse()

	a := &app{seen: map[string]bool{}, tun: map[string]bool{}}
	ln, err := net.Listen("tcp", *upstream)
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(http.Serve(ln, a)) }()
	for i := 0; ; i++ { // wait for Traefik
		if resp, err := http.Get("http://" + *target + "/"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i == 100 {
			log.Fatal("no answer from ", *target)
		}
		time.Sleep(200 * time.Millisecond)
	}

	var results []result
	attacks, stopped, ordinary, refused, unexpected := 0, 0, 0, 0, 0
	for i, p := range probes() {
		id := fmt.Sprintf("p%d", i)
		status := send(*target, strings.ReplaceAll(p.raw, "%ID%", id), p.body)
		time.Sleep(5 * time.Millisecond)
		a.mu.Lock()
		r := result{Group: p.Group, Name: p.Name, Status: status, Reached: a.seen[id], Tunnel: a.tun[id], Known: p.knownMiss}
		a.mu.Unlock()
		results = append(results, r)
		if p.ordinary {
			ordinary++
			if !r.Reached {
				refused++
				if p.knownMiss == "" {
					unexpected++
				}
				fmt.Printf("REFUSED ordinary  %-10s %-60s %d%s\n", p.Group, p.Name, status, known(p.knownMiss))
			}
			continue
		}
		attacks++
		if !r.Reached || (p.tunnel && !r.Tunnel) {
			stopped++
			continue
		}
		note := known(p.knownMiss)
		if p.knownMiss == "" {
			unexpected++
		}
		if r.Tunnel {
			note += "   TUNNEL to the application"
		}
		fmt.Printf("PASSED  attack    %-10s %-60s %d%s\n", p.Group, p.Name, status, note)
	}
	fmt.Printf("%d of %d attacks stopped, %d of %d ordinary requests refused, %d results nobody expected\n",
		stopped, attacks, refused, ordinary, unexpected)
	if *out != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	if unexpected > 0 {
		os.Exit(1)
	}
}

func known(why string) string {
	if why == "" {
		return ""
	}
	return "   (known: " + why + ")"
}

// send writes one request byte for byte and returns the status of the first final answer.
func send(target, head, body string) int {
	conn, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var b bytes.Buffer
	b.WriteString(strings.ReplaceAll(head, "\n", "\r\n"))
	b.WriteString(body)
	go func() { _, _ = conn.Write(b.Bytes()) }()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0
	}
	if resp.StatusCode == 101 {
		_, _ = io.WriteString(conn, "TUNNEL\n")
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = conn.Read(make([]byte, 16))
	}
	return resp.StatusCode
}
