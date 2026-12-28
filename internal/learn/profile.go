package learn

import (
	"strings"
	"sync"

	"github.com/naveenchander30/thyreos/internal/fields"
)

const (
	day        = 24 * 3600
	staleAfter = 30 * day
	weakAfter  = day
	sweepEvery = 60
)

// endpoint is the profile of one method on one path template. Fields after mu are guarded by
// it, or by Learner.mu held for writing.
type endpoint struct {
	uid   uint64 // distinguishes parameter names of different endpoints among newcomers
	quota quota

	mu          sync.Mutex
	samples     uint32
	clients     bigCrowd
	first, last int64
	params      map[paramKey]*param
	lastSweep   int64
}

// paramKey identifies a parameter. Array indexes in name are collapsed to "[]" for JSON.
type paramKey struct {
	name   string
	origin fields.Origin
	body   bool // ARGS_POST rather than ARGS_GET
}

// param is the profile of one parameter.
type param struct {
	present     uint32 // requests that had it
	skipped     uint32 // samples of the endpoint before the parameter was admitted
	lastSample  uint32 // endpoint sample that counted it last
	first, last int64
	empty       tally // empty values; all others are counted in shapes, lens and classes
	shapes      [numShapes]tally
	lens        [numLens]tally
	classes     [numClasses]tally
	enum        enumeration
}

// observation is one classified value.
type observation struct {
	key     paramKey
	hash    uint64 // of the value, if it is an identifier
	value   string // likewise
	length  int
	shape   shape
	classes uint8
}

func (p *param) add(o *observation, client uint64, now int64, opt *Options) {
	p.last = now
	if o.length == 0 {
		p.empty.add(client)
		return
	}
	p.shapes[o.shape].add(client)
	p.lens[lenBucket(o.length)].add(client)
	for c := range p.classes {
		if o.classes&(1<<c) != 0 {
			p.classes[c].add(client)
		}
	}
	p.enum.add(o, client, opt)
}

// values returns the counts of all non-empty values.
func (p *param) values() (t tally) {
	for _, s := range p.shapes {
		t.merge(s)
	}
	return t
}

// weak reports whether an entry may make room for another.
func weak(last, now int64, clients, minClients int) bool {
	idle := now - last
	return idle > staleAfter || idle > weakAfter && clients < minClients
}

// admit adds a parameter unless the endpoint is full. It returns nil if there is no room, and
// how many parameters were removed to make some.
func (e *endpoint) admit(key paramKey, now int64, opt *Options, room bool) (p *param, removed int) {
	if len(e.params) >= opt.MaxParamsPerEndpoint || !room {
		if now-e.lastSweep >= sweepEvery {
			e.lastSweep = now
			for k, q := range e.params {
				if weak(q.last, now, q.crowd(), min(opt.MinClients, maxCrowd)) {
					delete(e.params, k)
					removed++
				}
			}
		}
		if len(e.params) >= opt.MaxParamsPerEndpoint || !room && removed == 0 {
			return nil, removed
		}
	}
	key.name = strings.Clone(key.name) // it may point into a request
	p = &param{first: now, last: now, skipped: e.samples - 1}
	if e.params == nil {
		e.params = map[paramKey]*param{}
	}
	e.params[key] = p
	return p, removed
}

// crowd estimates how many clients sent the parameter.
func (p *param) crowd() int {
	t := p.values()
	t.merge(p.empty)
	return t.crowd()
}

// merge adds the profile of o, which must not be used afterwards.
func (e *endpoint) merge(o *endpoint, maxParams int) {
	for _, p := range e.params {
		p.lastSample = 0
	}
	for key, p := range o.params {
		p.lastSample = 0
		if mine := e.params[key]; mine != nil {
			mine.merge(p)
			continue
		}
		if len(e.params) >= maxParams {
			continue
		}
		if e.params == nil {
			e.params = map[paramKey]*param{}
		}
		e.params[key] = p
	}
	e.samples = satAdd(e.samples, o.samples)
	e.clients.merge(&o.clients)
	e.first, e.last = min(e.first, o.first), max(e.last, o.last)
}

func (p *param) merge(o *param) {
	p.present = satAdd(p.present, o.present)
	p.skipped = satAdd(p.skipped, o.skipped)
	p.lastSample = 0
	p.first, p.last = min(p.first, o.first), max(p.last, o.last)
	p.empty.merge(o.empty)
	for i := range p.shapes {
		p.shapes[i].merge(o.shapes[i])
	}
	for i := range p.lens {
		p.lens[i].merge(o.lens[i])
	}
	for i := range p.classes {
		p.classes[i].merge(o.classes[i])
	}
	p.enum.merge(&o.enum)
}

// presence is the share of requests that had the parameter while it was known.
func (p *param) presence(samples uint32) float64 {
	if samples <= p.skipped {
		return 0
	}
	return min(1, float64(p.present)/float64(samples-p.skipped))
}
