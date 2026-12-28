// cpubench measures what a WAF engine costs per request, with no network in between:
// a fixed set of requests is handed to the engine in a loop and the process's CPU time is
// divided by the number of requests.
//
// CPU time, not wall-clock time, so that waiting for a busy processor does not count. Other
// work on the machine still slows an engine down (shared caches, a busy sibling thread, a
// slower or throttled core), and that changes from second to second. So the engines take
// turns: for every request type, each engine is measured for a short while, one right after
// the other, and that is repeated for several rounds. Two figures come out of it:
//
//   - the CPU time per request of an engine: its best round, since interference only adds time;
//   - the cost of an engine relative to the first one: the median, over the rounds, of the
//     ratio of two measurements taken seconds apart. It holds up when the whole machine was
//     slow for a while, which the absolute figure does not.
//
// Every engine runs in a process of its own (this program starts itself with -worker),
// because Coraza's RE2 add-on replaces operators for the whole process.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/naveenchander30/thyreos/bench/engine"
	"github.com/naveenchander30/thyreos/bench/engine/corazaengine"
	"github.com/naveenchander30/thyreos/bench/engine/thyreosengine"
)

// builders lists the engines that can be measured. A new engine is added here.
var builders = map[string]func() (engine.Engine, error){
	// Coraza as it comes: Go's regexp package, no prefilter.
	"coraza": func() (engine.Engine, error) {
		return corazaengine.New(corazaengine.Options{Profile: corazaengine.Default})
	},
	// The fastest configuration Coraza offers: RE2 operators and the literal prefilter.
	"coraza-re2": func() (engine.Engine, error) {
		return corazaengine.New(corazaengine.Options{Profile: corazaengine.Default, RE2: true})
	},
	"thyreos": func() (engine.Engine, error) {
		return thyreosengine.New(thyreosengine.Options{Profile: corazaengine.Default})
	},
}

// loaded is a worker's first message: the rule set is in memory.
type loaded struct {
	LoadMsCPU  int64 `json:"load_ms_cpu"`
	ResidentMB int   `json:"resident_mb"`
}

// sample is a worker's answer to one request: one request type, measured once.
type sample struct {
	MsPerReq       float64 `json:"cpu_ms_per_request"`
	Blocked        bool    `json:"blocked"`
	ResidentPeakMB int     `json:"resident_mb_peak"`
}

// engineSummary is an engine's result over all rounds.
type engineSummary struct {
	Engine         string        `json:"engine"`
	LoadMsCPU      int64         `json:"load_ms_cpu"`
	ResidentMB     int           `json:"resident_mb_after_load"`
	ResidentPeakMB int           `json:"resident_mb_peak"`
	Results        []caseSummary `json:"results"`
}

type caseSummary struct {
	Case     string    `json:"case"`
	MsPerReq float64   `json:"cpu_ms_per_request"`          // best round
	Relative float64   `json:"relative_to_first_engine"`    // median over rounds of the back-to-back ratio
	ByRound  []float64 `json:"cpu_ms_per_request_by_round"` // every round
	Blocked  bool      `json:"blocked"`
	Attack   bool      `json:"attack"`
}

// worker is a running engine process the benchmark talks to.
type worker struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	answers *json.Decoder
	sum     *engineSummary
}

func main() {
	names := flag.String("engines", "coraza,coraza-re2", "engines to measure, comma separated; the first is the reference")
	rounds := flag.Int("rounds", 5, "how many times every request type is measured on every engine")
	budget := flag.Duration("budget", 1500*time.Millisecond, "CPU time to spend on one measurement")
	out := flag.String("out", "", "write the results as JSON to this file")
	workerFor := flag.String("worker", "", "internal: load this engine and measure on request")
	flag.Parse()

	if *workerFor != "" {
		runWorker(*workerFor, *budget)
		return
	}
	self, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	cs := cases()
	loadAtStart := loadAverage()
	var workers []*worker
	for _, name := range strings.Split(*names, ",") {
		if builders[name] == nil {
			log.Fatalf("unknown engine %q", name)
		}
		fmt.Fprintf(os.Stderr, "loading %s\n", name)
		w := &worker{cmd: exec.Command(self, "-worker", name, "-budget", budget.String()), sum: &engineSummary{Engine: name}}
		w.cmd.Stderr = os.Stderr
		w.stdin, _ = w.cmd.StdinPipe()
		stdout, _ := w.cmd.StdoutPipe()
		w.answers = json.NewDecoder(stdout)
		if err := w.cmd.Start(); err != nil {
			log.Fatal(err)
		}
		var l loaded
		if err := w.answers.Decode(&l); err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		w.sum.LoadMsCPU, w.sum.ResidentMB = l.LoadMsCPU, l.ResidentMB
		for _, c := range cs {
			w.sum.Results = append(w.sum.Results, caseSummary{Case: c.name, Attack: c.attack})
		}
		workers = append(workers, w)
	}

	for round := 1; round <= *rounds; round++ {
		fmt.Fprintf(os.Stderr, "round %d of %d\n", round, *rounds)
		for i := range cs {
			for _, w := range workers {
				fmt.Fprintln(w.stdin, i)
				var s sample
				if err := w.answers.Decode(&s); err != nil {
					log.Fatalf("%s: %v", w.sum.Engine, err)
				}
				r := &w.sum.Results[i]
				r.ByRound = append(r.ByRound, s.MsPerReq)
				r.Blocked = s.Blocked
				w.sum.ResidentPeakMB = max(w.sum.ResidentPeakMB, s.ResidentPeakMB)
			}
		}
	}
	var summaries []*engineSummary
	for _, w := range workers {
		w.stdin.Close()
		_ = w.cmd.Wait()
		for i := range w.sum.Results {
			r := &w.sum.Results[i]
			r.MsPerReq = slices.Min(r.ByRound)
			ratios := make([]float64, len(r.ByRound))
			for round, ms := range r.ByRound {
				ratios[round] = ms / workers[0].sum.Results[i].ByRound[round]
			}
			slices.Sort(ratios)
			r.Relative = ratios[len(ratios)/2]
		}
		summaries = append(summaries, w.sum)
	}

	report(summaries, *rounds)
	if *out != "" {
		data, _ := json.MarshalIndent(map[string]any{
			"clock": clock, "rounds": *rounds, "cpu_budget_per_measurement": budget.String(),
			"go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH, "cpus_available": runtime.NumCPU(),
			"load_average_at_start": loadAtStart,
			"engines":               summaries,
		}, "", "  ")
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

// runWorker loads one engine, says so, and then measures the request type whose number
// arrives on standard input, one line at a time, until standard input closes.
func runWorker(name string, budget time.Duration) {
	c0 := cpuNow()
	eng, err := builders[name]()
	if err != nil {
		log.Fatal(err)
	}
	loadMs := (cpuNow() - c0).Milliseconds()
	runtime.GC()
	answers := json.NewEncoder(os.Stdout)
	_ = answers.Encode(loaded{loadMs, procStatusMB("VmRSS")})

	cs := cases()
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		i, err := strconv.Atoi(lines.Text())
		if err != nil || i < 0 || i >= len(cs) {
			log.Fatalf("bad request %q", lines.Text())
		}
		c := &cs[i]
		runtime.GC()
		v := eng.Inspect(&c.req) // not counted: the first call runs on cold caches
		start, n := cpuNow(), 0
		for n < 1 || (cpuNow()-start < budget && n < 20000) {
			v = eng.Inspect(&c.req)
			n++
		}
		per := float64((cpuNow() - start).Microseconds()) / 1000 / float64(n)
		_ = answers.Encode(sample{per, v.Status != 0, procStatusMB("VmHWM")})
	}
}

func report(summaries []*engineSummary, rounds int) {
	header := func(title string) {
		fmt.Println(title)
		fmt.Printf("  %-40s", "")
		for _, s := range summaries {
			fmt.Printf(" %12s", s.Engine)
		}
		fmt.Println()
	}
	header(fmt.Sprintf("CPU time per request in ms, best of %d rounds (clock: %s)", rounds, clock))
	for i := range summaries[0].Results {
		fmt.Printf("  %-40s", summaries[0].Results[i].Case)
		for _, s := range summaries {
			fmt.Printf(" %12.3f", s.Results[i].MsPerReq)
		}
		fmt.Println()
	}
	if len(summaries) > 1 {
		header(fmt.Sprintf("the same relative to %s, measured back to back (median of %d rounds; below 1 is cheaper)", summaries[0].Engine, rounds))
		for i := range summaries[0].Results {
			fmt.Printf("  %-40s", summaries[0].Results[i].Case)
			for _, s := range summaries {
				fmt.Printf(" %12.2f", s.Results[i].Relative)
			}
			fmt.Println()
		}
	}
	header("loading and memory")
	row := func(label string, value func(*engineSummary) int64) {
		fmt.Printf("  %-40s", label)
		for _, s := range summaries {
			fmt.Printf(" %12d", value(s))
		}
		fmt.Println()
	}
	row("rule set load, ms CPU", func(s *engineSummary) int64 { return s.LoadMsCPU })
	row("resident memory after load, MB", func(s *engineSummary) int64 { return int64(s.ResidentMB) })
	row("peak resident memory, MB", func(s *engineSummary) int64 { return int64(s.ResidentPeakMB) })

	wrong, noisiest, where := 0, 1.0, ""
	for _, s := range summaries {
		for _, c := range s.Results {
			// How much the rounds disagree says how busy the machine was.
			if spread := slices.Max(c.ByRound) / c.MsPerReq; spread > noisiest {
				noisiest, where = spread, s.Engine+", "+c.Case
			}
			if c.Blocked != c.Attack {
				wrong++
				verdict := "allowed"
				if c.Blocked {
					verdict = "blocked"
				}
				fmt.Printf("NOTE: %s %s %q\n", s.Engine, verdict, c.Case)
			}
		}
	}
	if wrong == 0 {
		fmt.Println("every engine allowed the ordinary requests and blocked the attacks")
	}
	if where != "" {
		fmt.Printf("noisiest measurement: worst round %.1fx the best (%s)\n", noisiest, where)
	}
}

// loadAverage is the machine's one-minute load average where /proc has it, else "".
func loadAverage() string {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	return strings.Fields(string(data) + " ")[0]
}

// procStatusMB reads a memory figure (VmRSS: resident now, VmHWM: resident peak) from
// /proc/self/status, in megabytes. It is 0 where that file does not exist. The Go heap alone
// would leave out memory an engine holds outside it, as the RE2 add-on does.
func procStatusMB(key string) int {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == key+":" {
			kb, _ := strconv.Atoi(f[1])
			return kb >> 10
		}
	}
	return 0
}
