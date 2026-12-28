// load finds out what the service costs when somebody wants it to cost as much as possible, and
// what the plugin adds when nobody does.
//
//	-mode worst      crafted requests, one at a time, straight to the service: time and memory
//	-mode ramp       ordinary requests through Traefik, with and without the plugin
//	-mode overload   ordinary requests while others send the most expensive ones
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	service   = flag.String("service", "http://127.0.0.1:19500", "the service")
	guarded   = flag.String("guarded", "http://127.0.0.1:18090", "Traefik with the plugin")
	unguarded = flag.String("unguarded", "http://127.0.0.1:18091", "Traefik without it")
	pid       = flag.Int("pid", 0, "process id of the service, for its memory and CPU time")
	each      = flag.Duration("each", 4*time.Second, "time for each step of ramp and overload")
	attackers = flag.Int("attackers", 64, "concurrent expensive requests in overload")
	size      = flag.Int("size", mb, "overload: bytes of an expensive body")
	limit     = flag.Duration("limit", 3*time.Second, "worst: longest time one request may take")
)

func main() {
	mode := flag.String("mode", "", "worst, ramp or overload")
	flag.Parse()
	http.DefaultTransport.(*http.Transport).MaxIdleConnsPerHost = 1024
	http.DefaultTransport.(*http.Transport).MaxIdleConns = 4096
	ok := true
	switch *mode {
	case "worst":
		ok = worst()
	case "ramp":
		ramp()
	case "overload":
		ok = overload()
	default:
		flag.Usage()
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

// proc reads the memory in use and at its peak (MB), and the CPU time used so far.
func proc() (rss, peak int, cpu time.Duration) {
	if *pid == 0 {
		return
	}
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", *pid))
	for _, line := range strings.Split(string(status), "\n") {
		f := strings.Fields(line)
		if len(f) > 1 {
			n, _ := strconv.Atoi(f[1])
			switch f[0] {
			case "VmRSS:":
				rss = n >> 10
			case "VmHWM:":
				peak = n >> 10
			}
		}
	}
	stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", *pid))
	if _, rest, ok := strings.Cut(string(stat), ") "); ok {
		f := strings.Fields(rest)
		u, _ := strconv.Atoi(f[11])
		s, _ := strconv.Atoi(f[12])
		cpu = time.Duration(u+s) * 10 * time.Millisecond
	}
	return
}

type message struct {
	name, uri, kind string
	headers         [][]string
	body            string
}

func (m *message) frame() []byte {
	hs := append([][]string{{"Host", "shop.example.test"}, {"User-Agent", "Mozilla/5.0"}, {"Accept", "*/*"}}, m.headers...)
	if m.kind != "" {
		hs = append(hs, []string{"Content-Type", m.kind}, []string{"Content-Length", strconv.Itoa(len(m.body))})
	}
	method := "GET"
	if m.body != "" {
		method = "POST"
	}
	head, _ := json.Marshal(map[string]any{"method": method, "uri": m.uri, "proto": "HTTP/1.1", "remote_addr": "203.0.113.9", "headers": hs})
	b := binary.BigEndian.AppendUint32(nil, uint32(len(head)))
	return append(append(b, head...), m.body...)
}

func worst() bool {
	type row struct {
		m    message
		took time.Duration
		note string
	}
	var rows []row
	client := &http.Client{Timeout: time.Minute}
	for _, m := range crafted() {
		start := time.Now()
		resp, err := client.Post(*service+"/v1/request", "application/x-thyreos-1", bytes.NewReader(m.frame()))
		took := time.Since(start)
		note := ""
		if err != nil {
			note = "FAILED: " + err.Error()
		} else {
			var v struct {
				Decision struct {
					Action, Reason string
					Status         int
					Work           struct{ Used int64 }
				}
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if json.Unmarshal(b, &v) != nil {
				note = fmt.Sprintf("%d %.60s", resp.StatusCode, b)
			} else {
				note = fmt.Sprintf("%-5s %3d %5.1fM units, answer %d KB  %.50s", v.Decision.Action, v.Decision.Status, float64(v.Decision.Work.Used)/1e6, len(b)>>10, v.Decision.Reason)
			}
		}
		rows = append(rows, row{m, took, note})
	}
	slices.SortStableFunc(rows, func(a, b row) int { return int(b.took - a.took) })
	ok := true
	for _, r := range rows {
		mark := " "
		if r.took > *limit || strings.HasPrefix(r.note, "FAILED") {
			mark, ok = "!", false
		}
		fmt.Printf("%s %7.0f ms  %-44s %s\n", mark, float64(r.took.Microseconds())/1000, r.m.name, r.note)
	}
	rss, peak, _ := proc()
	fmt.Printf("%d requests, service memory now %d MB, peak %d MB\n", len(rows), rss, peak)
	return ok
}

// ordinary is what a shop's visitors send: mostly reads, some JSON.
var ordinary = []message{
	{uri: "/", headers: nil}, {uri: "/search?q=blue+running+shoes&sort=price&page=2"}, {uri: "/item/8812?ref=home"},
	{uri: "/api/cart", kind: "application/json", body: `{"item":8812,"qty":2,"note":"please gift wrap, it's a present"}`},
	{uri: "/assets/app.4f1c.js"},
}

type stats struct {
	mu     sync.Mutex
	took   []time.Duration
	status map[int]int
}

// drive sends requests from n clients until the time is over.
func drive(base string, n int, d time.Duration, pick func(i int) *message) *stats {
	s := &stats{status: map[int]int{}}
	client := &http.Client{Timeout: 20 * time.Second}
	var next atomic.Int64
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var took []time.Duration
			status := map[int]int{}
			for time.Now().Before(end) {
				m := pick(int(next.Add(1)))
				method := http.MethodGet
				if m.body != "" {
					method = http.MethodPost
				}
				req, err := http.NewRequest(method, base+m.uri, strings.NewReader(m.body))
				if err != nil {
					log.Fatal(err)
				}
				req.Host = "shop.example.test"
				req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0")
				req.Header.Set("Accept", "*/*")
				for _, h := range m.headers {
					req.Header.Add(h[0], h[1])
				}
				if m.kind != "" {
					req.Header.Set("Content-Type", m.kind)
				}
				start := time.Now()
				resp, err := client.Do(req)
				code := 0
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					code = resp.StatusCode
				}
				took = append(took, time.Since(start))
				status[code]++
			}
			s.mu.Lock()
			s.took = append(s.took, took...)
			for k, v := range status {
				s.status[k] += v
			}
			s.mu.Unlock()
		}()
	}
	wg.Wait()
	slices.Sort(s.took)
	return s
}

func (s *stats) at(q float64) float64 {
	if len(s.took) == 0 {
		return 0
	}
	return float64(s.took[int(q*float64(len(s.took)-1))].Microseconds()) / 1000
}

func (s *stats) failed() (n int) {
	for code, c := range s.status {
		if code != 200 {
			n += c
		}
	}
	return
}

func pickOrdinary(i int) *message { return &ordinary[i%len(ordinary)] }

func ramp() {
	fmt.Printf("%-8s %-10s %9s %8s %8s %8s  %s\n", "clients", "", "req/s", "p50 ms", "p95 ms", "p99 ms", "not 200")
	for _, n := range []int{1, 8, 32, 128, 512} {
		for _, t := range []struct{ name, base string }{{"no WAF", *unguarded}, {"plugin", *guarded}} {
			_, _, before := proc()
			s := drive(t.base, n, *each, pickOrdinary)
			_, _, after := proc()
			fmt.Printf("%-8d %-10s %9.0f %8.2f %8.2f %8.2f  %d", n, t.name, float64(len(s.took))/each.Seconds(), s.at(.5), s.at(.95), s.at(.99), s.failed())
			if t.name == "plugin" && *pid != 0 {
				fmt.Printf("  service: %.2f ms CPU per request", float64((after-before).Microseconds())/1000/float64(len(s.took)))
			}
			fmt.Println()
		}
	}
	rss, peak, _ := proc()
	fmt.Printf("service memory now %d MB, peak %d MB\n", rss, peak)
}

func overload() bool {
	var dear []message
	for _, m := range crafted() {
		if strings.HasPrefix(m.name, "JSON text of") {
			m.body = m.body[:len(`{"a":"`)] + strings.TrimRight(m.body[len(`{"a":"`):min(*size, len(m.body)-2)], `\`) + `"}`
			dear = append(dear, m)
		}
	}
	print := func(name string, s *stats) {
		fmt.Printf("%-34s %6d requests, p50 %.1f ms, p99 %.1f ms, status %v\n", name, len(s.took), s.at(.5), s.at(.99), s.status)
	}
	print("ordinary, alone", drive(*guarded, 8, *each, pickOrdinary))
	var wg sync.WaitGroup
	var bad *stats
	wg.Add(1)
	go func() {
		defer wg.Done()
		bad = drive(*guarded, *attackers, 3**each, func(i int) *message { return &dear[i%len(dear)] })
	}()
	time.Sleep(*each / 2)
	during := drive(*guarded, 8, 2**each, pickOrdinary)
	wg.Wait()
	print("ordinary, during the attack", during)
	print(fmt.Sprintf("expensive, from %d clients", *attackers), bad)
	time.Sleep(time.Second)
	after := drive(*guarded, 8, *each, pickOrdinary)
	print("ordinary, after it", after)
	rss, peak, _ := proc()
	fmt.Printf("service memory now %d MB, peak %d MB\n", rss, peak)
	return after.failed() == 0
}
