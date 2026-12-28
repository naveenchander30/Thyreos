package learn

import (
	"crypto/rand"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/naveenchander30/thyreos/internal/fields"
)

// Options configures a Learner. Zero values mean the defaults; values out of range are moved
// to the nearest sensible one.
type Options struct {
	// An endpoint, and each parameter on it, is judged after this many samples from this many
	// different clients spread over at least this time.
	MinSamples int           // default 1000
	MinClients int           // default 20; for parameters at most 200 are asked for
	MinAge     time.Duration // default 7 days

	// A shape, length or character class belongs to the profile if it makes up OutlierShare of
	// the values and OutlierClients clients sent it.
	OutlierShare   float64 // default 0.005
	OutlierClients int     // default 4
	// EnumClients clients must send a value before its text may be remembered.
	EnumClients int // default 10

	MaxEndpoints         int // default 1000
	MaxParams            int // default 10000, over all endpoints; about 1.2 KB each
	MaxParamsPerEndpoint int // default 64

	VaryDistinct int    // different values that make a path position a parameter; default 64
	ClientQuota  uint32 // samples per client, endpoint and hour; default 60

	// Rule ids are taken from [IDBase, IDBase+IDCount).
	IDBase  int // default 9500000
	IDCount int // default 40000

	MaxProfileBytes int64 // limit for Load; default 64 MiB

	Now     func() time.Time // default time.Now
	HashKey *[16]byte        // default random; set it only in tests
}

// maxCrowd is the most clients the small per-parameter sketch can tell apart reliably.
const maxCrowd = 200

func (o *Options) setDefaults() {
	set := func(v *int, def, lo, hi int) {
		if *v == 0 {
			*v = def
		}
		*v = min(max(*v, lo), hi)
	}
	set(&o.MinSamples, 1000, 1, 1<<31-1)
	set(&o.MinClients, 20, 1, 5000)
	set(&o.OutlierClients, 4, 1, 64)
	set(&o.EnumClients, 10, 2, maxCrowd)
	set(&o.MaxEndpoints, 1000, 1, 100_000)
	set(&o.MaxParams, 10_000, 1, 1_000_000)
	set(&o.MaxParamsPerEndpoint, 64, 1, 1024)
	set(&o.VaryDistinct, 64, 2, varietyBits/2)
	set(&o.IDBase, 9_500_000, 1, 1<<31-1-1_000_000)
	set(&o.IDCount, 40_000, 1, 1_000_000)
	if o.MinAge == 0 {
		o.MinAge = 7 * 24 * time.Hour
	}
	if !(o.OutlierShare > 0 && o.OutlierShare < 0.5) { // also catches NaN
		o.OutlierShare = 0.005
	}
	if o.ClientQuota == 0 {
		o.ClientQuota = 60
	}
	if o.MaxProfileBytes <= 0 {
		o.MaxProfileBytes = 64 << 20
	}
	if o.Now == nil {
		o.Now = time.Now
	}
}

// Learner builds endpoint profiles. All methods are safe for concurrent use.
type Learner struct {
	opt                            Options
	clientKey, pathKey             hashKey
	nameKey, valueKey, varietySeed hashKey

	// mu guards the tree. Lock order: mu, then endpoint.mu. newcomers.mu is taken alone or
	// under mu.
	mu        sync.RWMutex
	root      *node
	endpoints int
	nodes     int
	lastSweep int64

	params atomic.Int64
	uid    atomic.Uint64

	newcomers newcomers

	idMu sync.Mutex
	ids  map[string]int // suggestion key to rule id

	seen, learned, blocked, refused, overQuota, dropped atomic.Uint64
}

// New returns an empty Learner.
func New(opt Options) *Learner {
	opt.setDefaults()
	var key [16]byte
	if opt.HashKey != nil {
		key = *opt.HashKey
	} else {
		_, _ = rand.Read(key[:]) // never returns an error since Go 1.24
	}
	k := newHashKey(key)
	return &Learner{
		opt: opt, root: &node{}, ids: map[string]int{},
		clientKey: k.derive("client"), pathKey: k.derive("path"), nameKey: k.derive("name"),
		valueKey: k.derive("value"), varietySeed: k.derive("variety"),
	}
}

// Stats counts what happened to the requests given to Observe since the start.
type Stats struct {
	Endpoints int    `json:"endpoints"` // admitted now
	Params    int    `json:"params"`    // admitted now
	Seen      uint64 `json:"seen"`      // all calls
	Learned   uint64 `json:"learned"`   // added to a profile
	Blocked   uint64 `json:"blocked"`   // ignored because the engine did not allow them
	Refused   uint64 `json:"refused"`   // method or path not learnable, or not admitted (yet)
	OverQuota uint64 `json:"over_quota"`
	Dropped   uint64 `json:"dropped"` // a lock was taken; Observe never waits
}

// Stats returns the current counters.
func (l *Learner) Stats() Stats {
	l.mu.RLock()
	n := l.endpoints
	l.mu.RUnlock()
	return Stats{
		Endpoints: n, Params: int(l.params.Load()),
		Seen: l.seen.Load(), Learned: l.learned.Load(), Blocked: l.blocked.Load(),
		Refused: l.refused.Load(), OverQuota: l.overQuota.Load(), Dropped: l.dropped.Load(),
	}
}

const (
	maxFields   = 128     // values looked at per request
	maxNameLen  = 128     // longer parameter names are ignored
	maxNewNames = 8       // unknown parameter names considered per request
	scanBudget  = 1 << 16 // bytes classified per request
)

// scratch holds the per-request buffers.
type scratch struct {
	segs [maxSegments]segment
	key  []byte
	obs  []observation
}

var scratchPool = sync.Pool{New: func() any {
	return &scratch{key: make([]byte, 0, 256), obs: make([]observation, 0, 32)}
}}

// Observe learns from one request. path must be spelled as REQUEST_FILENAME is, because the
// suggested rules compare that; empty means p.Filename. allowed says that the engine found
// nothing: in detection mode pass false for requests that would have been blocked.
//
// It never waits for a lock. When another goroutine holds the one it needs, the request is
// not learned from and counted in Stats.Dropped.
func (l *Learner) Observe(method, path string, p *fields.Parsed, allowed bool) {
	l.seen.Add(1)
	if !allowed || p == nil {
		l.blocked.Add(1)
		return
	}
	if path == "" {
		path = p.Filename
	}
	s := scratchPool.Get().(*scratch)
	defer func() {
		clear(s.obs) // do not keep request data alive
		s.obs = s.obs[:0]
		clear(s.segs[:])
		scratchPool.Put(s)
	}()
	m := methodIndex(method)
	segs, ok := splitPath(path, s.segs[:])
	if m < 0 || !ok {
		l.refused.Add(1)
		return
	}
	now := l.opt.Now().Unix()
	client := l.client(p.RemoteAddr)

	if !l.mu.TryRLock() {
		l.dropped.Add(1)
		return
	}
	ep, at, i := l.root.resolve(m, segs)
	if ep != nil {
		l.record(ep, p, client, now, s)
		l.mu.RUnlock()
		return
	}
	todo, ok := l.consider(m, segs, at, i, client, now, s)
	l.mu.RUnlock()
	switch {
	case !ok:
		l.dropped.Add(1)
		return
	case todo == steps{}:
		l.refused.Add(1)
		return
	}
	// The write lock is not waited for either. The newcomer keeps its slot, so the next
	// request for this path tries again.
	if !l.mu.TryLock() {
		l.dropped.Add(1)
		return
	}
	defer l.mu.Unlock()
	if todo.collapse {
		l.root.collapseAt(m, segs, l)
	}
	if todo.endpoint {
		l.admit(m, segs, now)
	} else if todo.prefix {
		l.admit(-1, segs[:i+1], now)
	}
	if ep, _, _ = l.root.resolve(m, segs); ep == nil {
		l.refused.Add(1)
		return
	}
	l.record(ep, p, client, now, s)
}

// client hashes the address. IPv6 clients usually own a whole /64, so that is what counts.
func (l *Learner) client(addr string) uint64 {
	if a, err := netip.ParseAddr(addr); err == nil {
		a = a.Unmap()
		b := a.As16()
		if a.Is6() {
			clear(b[8:])
		}
		return sum(l.clientKey, b[:])
	}
	return sum(l.clientKey, addr)
}

// steps says what an unknown path has earned.
type steps struct {
	endpoint bool // admit it as an endpoint
	prefix   bool // admit the part up to the first unknown literal, without an endpoint
	collapse bool // make the position of that literal a parameter
}

// consider handles a request for an unknown endpoint, whose first unknown literal is segs[i]
// below at unless at is nil. ok is false if the lock was taken.
//
// Prefixes are admitted on their own because the variable part may come later: nobody but
// alice requests /users/alice/settings, but /users is common to all.
func (l *Learner) consider(m int, segs []segment, at *node, i int, client uint64, now int64, s *scratch) (todo steps, ok bool) {
	safe, prefixSafe := true, false
	var value, prefix uint64
	key := append(s.key[:0], 0xff)
	for j, seg := range segs {
		safe = safe && (seg.isParam() || safeLiteral(seg.lit))
		key = append(append(key, seg.lit...), '/')
		if at != nil && j == i && j < len(segs)-1 && safe {
			prefix, prefixSafe = sum(l.pathKey, key), true
		}
	}
	key[0] = byte(m)
	s.key = key
	hash := sum(l.pathKey, key)
	if at != nil {
		value = sum(l.varietySeed, segs[i].lit)
	}
	if !l.newcomers.mu.TryLock() {
		return steps{}, false
	}
	defer l.newcomers.mu.Unlock()
	if at != nil {
		at.variety.add(value, client)
		todo.collapse = at.variety.count()+len(at.lit) >= l.opt.VaryDistinct
	}
	if safe {
		todo.endpoint = l.newcomers.see(hash, client, now)
	}
	if prefixSafe {
		todo.prefix = l.newcomers.see(prefix, client, now)
	}
	return todo, true
}

// collapseAt collapses the position of the first unknown literal of segs.
func (n *node) collapseAt(method int, segs []segment, l *Learner) {
	if _, at, _ := n.resolve(method, segs); at != nil {
		at.collapse(l)
	}
}

// nodesPerEndpoint bounds the tree: at most this many nodes per allowed endpoint.
const nodesPerEndpoint = 4

func (l *Learner) full() bool {
	return l.endpoints >= l.opt.MaxEndpoints || l.nodes+maxSegments > l.maxNodes()
}

func (l *Learner) maxNodes() int { return nodesPerEndpoint*l.opt.MaxEndpoints + maxSegments }

// admit creates an endpoint, or only its nodes if m is negative, if there is room. The caller
// holds mu for writing.
func (l *Learner) admit(m int, segs []segment, now int64) {
	// The tree may have changed since segs were resolved.
	if ep, _, _ := l.root.resolve(max(m, 0), segs); ep != nil {
		return
	}
	for _, seg := range segs {
		if !seg.isParam() && !safeLiteral(seg.lit) {
			return
		}
	}
	if l.full() && now-l.lastSweep >= sweepEvery {
		l.lastSweep = now
		l.root.prune(func(ep *endpoint) bool {
			return weak(ep.last, now, ep.clients.count(), l.opt.MinClients)
		})
		l.recount()
	}
	if l.full() {
		return
	}
	last, created := l.root.insert(segs)
	l.nodes += created
	if m >= 0 {
		last.eps[m] = &endpoint{uid: l.uid.Add(1), first: now, last: now}
		l.endpoints++
	}
}

// recount refreshes the totals after a change to the tree. The caller holds mu for writing.
func (l *Learner) recount() {
	l.endpoints = 0
	l.nodes = l.root.size()
	params := 0
	l.root.walk(nil, func(_ int, _ []segment, ep *endpoint) {
		l.endpoints++
		params += len(ep.params)
	})
	l.params.Store(int64(params))
}

// record adds one request to a profile. The caller holds mu.
func (l *Learner) record(ep *endpoint, p *fields.Parsed, client uint64, now int64, s *scratch) {
	if !ep.quota.take(client, now, l.opt.ClientQuota) {
		l.overQuota.Add(1)
		return
	}
	budget := scanBudget
	l.classifyAll(s, p.ArgsGet, false, &budget)
	l.classifyAll(s, p.ArgsPost, true, &budget)

	if !ep.mu.TryLock() {
		l.dropped.Add(1)
		return
	}
	defer ep.mu.Unlock()
	l.learned.Add(1)
	ep.samples = satAdd(ep.samples, 1)
	ep.clients.add(client)
	ep.last = max(ep.last, now)
	unknown := 0
	for i := range s.obs {
		o := &s.obs[i]
		q := ep.params[o.key]
		if q == nil {
			if unknown++; unknown > maxNewNames {
				continue
			}
			if q = l.admitParam(ep, o.key, client, now, s); q == nil {
				continue
			}
		}
		if q.lastSample != ep.samples {
			q.lastSample = ep.samples
			q.present = satAdd(q.present, 1)
		}
		q.add(o, client, now, &l.opt)
	}
}

func (l *Learner) admitParam(ep *endpoint, key paramKey, client uint64, now int64, s *scratch) *param {
	b := s.key[:0]
	for uid, i := ep.uid, 0; i < 8; i++ {
		b = append(b, byte(uid))
		uid >>= 8
	}
	where := byte(key.origin) << 1
	if key.body {
		where |= 1
	}
	s.key = append(append(b, where), key.name...)
	hash := sum(l.nameKey, s.key)
	if !l.newcomers.mu.TryLock() {
		return nil
	}
	admit := l.newcomers.see(hash, client, now)
	l.newcomers.mu.Unlock()
	if !admit {
		return nil
	}
	// Reserving first keeps the total exact when several endpoints admit at once.
	room := l.params.Add(1) <= int64(l.opt.MaxParams)
	q, removed := ep.admit(key, now, &l.opt, room)
	if q == nil {
		removed++
	}
	l.params.Add(-int64(removed))
	return q
}

// classifyAll appends an observation per field. Only fields within the budget are looked at.
func (l *Learner) classifyAll(s *scratch, list []fields.Field, body bool, budget *int) {
	for i := range list {
		f := &list[i]
		if len(s.obs) == maxFields || *budget <= 0 {
			return
		}
		origin := f.Origin
		if origin == fields.FromUnknown {
			if origin = fields.FromQuery; body {
				origin = fields.FromForm
			}
		}
		if !learnable(origin) || !validName(f.Name) {
			continue
		}
		name := f.Name
		if origin == fields.FromJSON {
			name = collapseIndexes(name)
		}
		o := observation{key: paramKey{name, origin, body}, length: len(f.Value)}
		if o.length > 0 {
			o.shape, o.classes = classify(f.Value)
			*budget -= min(o.length, maxScan)
			if isIdentifier(f.Value) {
				o.value, o.hash = f.Value, sum(l.valueKey, f.Value)
			}
		}
		s.obs = append(s.obs, o)
	}
}

func learnable(o fields.Origin) bool {
	switch o {
	case fields.FromQuery, fields.FromForm, fields.FromMultipart, fields.FromJSON, fields.FromGraphQL:
		return true
	}
	return false
}

// validName reports whether a parameter name can be stored: short, printable, valid UTF-8.
func validName(s string) bool {
	if len(s) > maxNameLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

const anyIndex = "[]"

// collapseIndexes turns "json.items.0.name" into "json.items.[].name". It cannot tell an
// array index from an object key made of digits, which is just as variable.
func collapseIndexes(name string) string {
	found := false
	for i := 1; i < len(name) && !found; i++ {
		found = name[i-1] == '.' && isDigit(name[i])
	}
	if !found {
		return name
	}
	parts := strings.Split(name, ".")
	for i, p := range parts {
		if p != "" && i > 0 && digits(p) == len(p) {
			parts[i] = anyIndex
		}
	}
	return strings.Join(parts, ".")
}
