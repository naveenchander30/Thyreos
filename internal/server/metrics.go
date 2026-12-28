package server

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/naveenchander30/thyreos/engine"
)

const (
	phaseRequest  = "request"
	phaseResponse = "response"
)

// maxRuleSeries bounds the rule ids that get a time series of their own.
const maxRuleSeries = 1000

var durationBuckets = [...]float64{.0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5}

type histogram struct {
	buckets [len(durationBuckets) + 1]atomic.Int64 // the last one is +Inf
	nanos   atomic.Int64
}

func (h *histogram) observe(d time.Duration) {
	i, _ := slices.BinarySearch(durationBuckets[:], d.Seconds())
	h.buckets[i].Add(1)
	h.nanos.Add(int64(d))
}

// ruleCounter counts by rule id; ids beyond the limit share the label "other".
type ruleCounter struct {
	mu    sync.Mutex
	count map[int]int64
	other int64
}

func (c *ruleCounter) add(id int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.count[id]; !known && len(c.count) >= maxRuleSeries {
		c.other++
		return
	}
	if c.count == nil {
		c.count = map[int]int64{}
	}
	c.count[id]++
}

type phaseMetrics struct {
	allowed, blocked atomic.Int64
	work             atomic.Int64
	workExceeded     atomic.Int64
	duration         histogram
}

type metrics struct {
	request, response phaseMetrics
	blocks, matches   ruleCounter

	busy, panics, evicted, expired, unknownTx, badFrames atomic.Int64
	bodyOver, logDropped, reloads, reloadFailures        atomic.Int64
}

func (m *metrics) decision(phase string, d *engine.Decision, took time.Duration) {
	p := &m.request
	if phase == phaseResponse {
		p = &m.response
	}
	p.duration.observe(took)
	p.work.Add(max(d.Work.Used, 0))
	if d.Work.Exceeded {
		p.workExceeded.Add(1)
	}
	if d.Action != engine.ActionBlock {
		p.allowed.Add(1)
		return
	}
	p.blocked.Add(1)
	m.blocks.add(d.RuleID)
	seen := make(map[int]bool, len(d.Matches))
	for _, match := range d.Matches {
		if !seen[match.RuleID] {
			seen[match.RuleID] = true
			m.matches.add(match.RuleID)
		}
	}
}

// write prints everything in the Prometheus text format.
func (m *metrics) write(w io.Writer, open int) {
	family := func(name, kind, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	phases := []struct {
		name string
		*phaseMetrics
	}{{phaseRequest, &m.request}, {phaseResponse, &m.response}}

	family("thyreos_inspections_total", "counter", "Inspected messages by verdict.")
	for _, p := range phases {
		fmt.Fprintf(w, "thyreos_inspections_total{phase=%q,action=\"allow\"} %d\n", p.name, p.allowed.Load())
		fmt.Fprintf(w, "thyreos_inspections_total{phase=%q,action=\"block\"} %d\n", p.name, p.blocked.Load())
	}
	family("thyreos_inspection_duration_seconds", "histogram", "Time the engine spent on a message.")
	for _, p := range phases {
		var sum int64
		for i := range p.duration.buckets {
			le := "+Inf"
			if i < len(durationBuckets) {
				le = strconv.FormatFloat(durationBuckets[i], 'g', -1, 64)
			}
			sum += p.duration.buckets[i].Load()
			fmt.Fprintf(w, "thyreos_inspection_duration_seconds_bucket{phase=%q,le=%q} %d\n", p.name, le, sum)
		}
		fmt.Fprintf(w, "thyreos_inspection_duration_seconds_sum{phase=%q} %g\n", p.name, time.Duration(p.duration.nanos.Load()).Seconds())
		fmt.Fprintf(w, "thyreos_inspection_duration_seconds_count{phase=%q} %d\n", p.name, sum)
	}
	family("thyreos_work_units_total", "counter", "Deterministic inspection work, roughly bytes looked at.")
	for _, p := range phases {
		fmt.Fprintf(w, "thyreos_work_units_total{phase=%q} %d\n", p.name, p.work.Load())
	}
	family("thyreos_work_limit_exceeded_total", "counter", "Inspections stopped at the work limit.")
	for _, p := range phases {
		fmt.Fprintf(w, "thyreos_work_limit_exceeded_total{phase=%q} %d\n", p.name, p.workExceeded.Load())
	}
	rules := func(name, help string, c *ruleCounter) {
		family(name, "counter", help)
		c.mu.Lock()
		defer c.mu.Unlock()
		ids := make([]int, 0, len(c.count))
		for id := range c.count {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			fmt.Fprintf(w, "%s{rule_id=\"%d\"} %d\n", name, id, c.count[id])
		}
		if c.other > 0 {
			fmt.Fprintf(w, "%s{rule_id=\"other\"} %d\n", name, c.other)
		}
	}
	rules("thyreos_blocks_total", "Blocked messages by the rule that interrupted (0: not a rule).", &m.blocks)
	rules("thyreos_blocked_matches_total", "Blocked messages by each rule that fired in them.", &m.matches)

	family("thyreos_open_transactions", "gauge", "Allowed requests waiting for their response.")
	fmt.Fprintf(w, "thyreos_open_transactions %d\n", open)
	for _, c := range []struct {
		name, help string
		v          *atomic.Int64
	}{
		{"thyreos_transactions_expired_total", "Transactions closed because no response arrived in time.", &m.expired},
		{"thyreos_transactions_evicted_total", "Transactions closed early to stay within the limits.", &m.evicted},
		{"thyreos_transactions_unknown_total", "Responses for an unknown, used or expired transaction.", &m.unknownTx},
		{"thyreos_body_limit_exceeded_total", "Bodies larger than max_body.", &m.bodyOver},
		{"thyreos_bad_messages_total", "Malformed calls to the service.", &m.badFrames},
		{"thyreos_too_busy_total", "Messages that waited too long for a free processor.", &m.busy},
		{"thyreos_engine_panics_total", "Panics recovered from the engine.", &m.panics},
		{"thyreos_log_dropped_total", "Decision log lines dropped because the output was too slow.", &m.logDropped},
		{"thyreos_reloads_total", "Successful rule reloads.", &m.reloads},
		{"thyreos_reload_failures_total", "Failed rule reloads; the previous rules stayed active.", &m.reloadFailures},
	} {
		family(c.name, "counter", c.help)
		fmt.Fprintf(w, "%s %d\n", c.name, c.v.Load())
	}
}
