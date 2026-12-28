package server

import (
	"container/heap"
	"context"
	"sync"
	"time"
)

const (
	// largeMessage is the size from which a message may only use half of the places: inspecting
	// it can take long, and nothing interrupts an inspection that has begun.
	largeMessage = 32 << 10
	// maxWait for a place. Less than the plugin's timeout, so that the answer still arrives.
	maxWait = 2 * time.Second
)

// gate lets as many inspections run at once as there are processors, and the smallest waiting
// message goes first. The time an inspection takes grows with the size of the message, so
// somebody who sends expensive requests waits behind everybody else instead of in front of them.
type gate struct {
	mu          sync.Mutex
	free        int // places
	freeLarge   int // how many of them large messages may still take
	small, huge waiters
}

type waiter struct {
	size  int64
	ready chan struct{} // closed when the waiter has its place
	index int           // in the heap; -1 when it is not waiting any more
}

func newGate(processors int) *gate {
	return &gate{free: processors, freeLarge: max(1, processors/2)}
}

// enter waits for a place. release must be called afterwards; it is nil if there was none in time.
// Responses go before requests: the work on their requests is already done.
func (g *gate) enter(ctx context.Context, size int64, response bool) (release func()) {
	large := size >= largeMessage
	w := &waiter{size: size, ready: make(chan struct{})}
	if response {
		w.size -= 1 << 40
	}
	g.mu.Lock()
	if large {
		heap.Push(&g.huge, w)
	} else {
		heap.Push(&g.small, w)
	}
	g.next()
	g.mu.Unlock()

	release = func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.free++
		if large {
			g.freeLarge++
		}
		g.next()
	}
	select {
	case <-w.ready:
		return release
	default:
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-w.ready:
		return release
	case <-timer.C:
	case <-ctx.Done(): // nobody waits for the answer any more
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if w.index < 0 { // got its place at the last moment
		return release
	}
	if large {
		heap.Remove(&g.huge, w.index)
	} else {
		heap.Remove(&g.small, w.index)
	}
	return nil
}

// next hands out free places. The lock must be held.
func (g *gate) next() {
	for g.free > 0 {
		var w *waiter
		switch {
		case len(g.small) > 0:
			w = heap.Pop(&g.small).(*waiter)
		case len(g.huge) > 0 && g.freeLarge > 0:
			w = heap.Pop(&g.huge).(*waiter)
			g.freeLarge--
		default:
			return
		}
		g.free--
		close(w.ready)
	}
}

// waiters is a heap with the smallest message on top.
type waiters []*waiter

func (h waiters) Len() int           { return len(h) }
func (h waiters) Less(i, j int) bool { return h[i].size < h[j].size }
func (h waiters) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}

func (h *waiters) Push(x any) {
	w := x.(*waiter)
	w.index = len(*h)
	*h = append(*h, w)
}

func (h *waiters) Pop() any {
	old := *h
	w := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	w.index = -1
	return w
}
