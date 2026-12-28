package learn

import (
	"math/bits"
	"sync"
)

const (
	newcomerSets = 1024
	newcomerWays = 8

	// A path or name is admitted once this many clients have sent it.
	admitClients = 3

	// newcomerQuota is how many new paths and names one client may propose per hour.
	newcomerQuota = 64
)

// newcomer is a path or parameter name that has not been admitted yet, as a hash.
type newcomer struct {
	key     uint64 // 0: free
	clients uint64
	last    int64
}

// newcomers is the fixed-size waiting room described in the package documentation. Callers
// hold mu.
type newcomers struct {
	mu    sync.Mutex
	set   [newcomerSets][newcomerWays]newcomer
	quota quota
}

// see records a sighting and reports whether the newcomer should be admitted.
func (c *newcomers) see(key, client uint64, now int64) bool {
	key |= 1
	set := &c.set[key>>32%newcomerSets]
	victim := &set[0]
	for i := range set {
		e := &set[i]
		if e.key == key {
			e.clients |= tallyBit(client)
			e.last = now
			return bits.OnesCount64(e.clients) >= admitClients
		}
		if victim.key != 0 && (e.key == 0 || e.weaker(victim)) {
			victim = e
		}
	}
	if c.quota.take(client, now, newcomerQuota) {
		*victim = newcomer{key: key, clients: tallyBit(client), last: now}
	}
	return false
}

// weaker orders entries by how readily they are given up.
func (e *newcomer) weaker(o *newcomer) bool {
	a, b := bits.OnesCount64(e.clients), bits.OnesCount64(o.clients)
	return a < b || a == b && e.last < o.last
}
