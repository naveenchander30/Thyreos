package server

import (
	"context"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGateSmallestFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGate(1)
		hold := g.enter(t.Context(), 1, false)
		var mu sync.Mutex
		var order []int64
		var wg sync.WaitGroup
		for _, size := range []int64{50, largeMessage + 1, 10, 30, largeMessage, 20} {
			wg.Go(func() {
				release := g.enter(t.Context(), size, false)
				mu.Lock()
				order = append(order, size)
				mu.Unlock()
				release()
			})
		}
		wg.Go(func() { // a response goes before all requests of its class
			release := g.enter(t.Context(), 40, true)
			mu.Lock()
			order = append(order, -1)
			mu.Unlock()
			release()
		})
		synctest.Wait()
		hold()
		wg.Wait()
		want := []int64{-1, 10, 20, 30, 50, largeMessage, largeMessage + 1}
		for i := range want {
			if order[i] != want[i] {
				t.Fatalf("order %v, want %v", order, want)
			}
		}
	})
}

func TestGateGivesUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGate(4)
		a, b := g.enter(t.Context(), largeMessage, false), g.enter(t.Context(), largeMessage, false)
		start := time.Now()
		if g.enter(t.Context(), largeMessage, false) != nil || time.Since(start) != maxWait {
			t.Errorf("a third large message, after %v", time.Since(start))
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if g.enter(ctx, largeMessage, false) != nil {
			t.Error("a client that left got a place")
		}
		if small := g.enter(ctx, 1, false); small == nil {
			t.Error("a small message has to find a place")
		} else {
			small()
		}
		a()
		b()
		if g.free != 4 || g.freeLarge != 2 || len(g.small)+len(g.huge) != 0 {
			t.Errorf("places were lost: %+v", g)
		}
	})
}

func TestGateUnderRace(t *testing.T) {
	g := newGate(4)
	var running, large atomic.Int64
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for range 200 {
				size := rand.Int64N(2 * largeMessage)
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(300))*time.Microsecond)
				if release := g.enter(ctx, size, rand.IntN(2) == 0); release != nil {
					if running.Add(1) > 4 || (size >= largeMessage && large.Add(1) > 2) {
						t.Error("too many at once")
					}
					runtime.Gosched()
					if size >= largeMessage {
						large.Add(-1)
					}
					running.Add(-1)
					release()
				}
				cancel()
			}
		})
	}
	wg.Wait()
	if g.free != 4 || g.freeLarge != 2 || len(g.small)+len(g.huge) != 0 {
		t.Errorf("places were lost: %+v", g)
	}
}
