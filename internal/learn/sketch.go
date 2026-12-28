package learn

import (
	"math"
	"math/bits"
	"sync/atomic"
)

// The sketches below take independent bits of one client hash.
func quotaSlot(client uint64) int { return int(client % quotaSlots) }
func tallyBit(client uint64) uint64 {
	return 1 << (client >> 58)
}
func crowdBit(client uint64) int { return int(client>>40) & (crowdBits - 1) }

// tally counts events and, roughly, the different clients that caused them.
type tally struct {
	clients uint64 // bitmap over tallyBit
	n       uint32
	// base is the client count from before a restart. Hash keys differ between processes, so
	// the old bitmap cannot be continued; adding the counts would let one client count again
	// after every restart. The larger of the two is used instead.
	base uint16
}

func (t *tally) add(client uint64) {
	t.clients |= tallyBit(client)
	t.n = satAdd(t.n, 1)
}

func (t *tally) merge(o tally) {
	t.clients |= o.clients
	t.n = satAdd(t.n, o.n)
	t.base = max(t.base, o.base)
}

// crowd estimates the number of clients. It is exact for a few and tops out near 260.
func (t tally) crowd() int {
	return int(min(uint32(max(int(t.base), estimate(bits.OnesCount64(t.clients), 64))), t.n))
}

func satAdd(a, b uint32) uint32 {
	if a > math.MaxUint32-b {
		return math.MaxUint32
	}
	return a + b
}

// estimate is linear counting: the expected number of distinct items that set `set` of `size`
// bits.
func estimate(set, size int) int {
	if set == 0 {
		return 0
	}
	free := max(float64(size-set), 1)
	return max(set, int(math.Round(-float64(size)*math.Log(free/float64(size)))))
}

const crowdBits = 1024

// bigCrowd counts the clients of an endpoint, up to about 7000.
type bigCrowd struct {
	bitmap [crowdBits / 64]uint64
	base   uint32
}

func (c *bigCrowd) add(client uint64) {
	b := crowdBit(client)
	c.bitmap[b/64] |= 1 << (b % 64)
}

func (c *bigCrowd) merge(o *bigCrowd) {
	for i, w := range o.bitmap {
		c.bitmap[i] |= w
	}
	c.base = max(c.base, o.base)
}

func (c *bigCrowd) count() int {
	set := 0
	for _, w := range c.bitmap {
		set += bits.OnesCount64(w)
	}
	return max(int(c.base), estimate(set, crowdBits))
}

const (
	quotaSlots  = 128
	quotaWindow = 3600 // seconds
)

// quota limits how much one client contributes per hour. Clients that share a slot share the
// allowance, so a busy endpoint is sampled rather than counted.
type quota struct {
	epoch atomic.Int64
	used  [quotaSlots]atomic.Uint32
}

func (q *quota) take(client uint64, now int64, limit uint32) bool {
	epoch := now / quotaWindow
	if old := q.epoch.Load(); old != epoch && q.epoch.CompareAndSwap(old, epoch) {
		for i := range q.used {
			q.used[i].Store(0)
		}
	}
	slot := &q.used[quotaSlot(client)]
	return slot.Load() < limit && slot.Add(1) <= limit
}
