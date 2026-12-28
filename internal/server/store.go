package server

import (
	"container/list"
	"sync"
	"time"

	"github.com/naveenchander30/thyreos/engine"
)

// transaction is an allowed request that waits for its response. Whoever takes it out of the
// store owns it and must close it; that is what makes Close happen exactly once.
type transaction struct {
	id   string
	tx   engine.Transaction
	size int64 // bytes of request it keeps alive
	at   time.Time
	info requestInfo
}

// store keeps open transactions until they are taken, expire or are pushed out.
type store struct {
	ttl      time.Duration
	maxCount int
	maxBytes int64
	close    func(engine.Transaction)
	metrics  *metrics

	mu     sync.Mutex
	byID   map[string]*list.Element
	order  *list.List // oldest first
	bytes  int64
	closed bool

	stop chan struct{}
	done chan struct{}
}

func newStore(ttl time.Duration, maxCount int, maxBytes int64, m *metrics, closeTx func(engine.Transaction)) *store {
	s := &store{
		ttl: ttl, maxCount: maxCount, maxBytes: maxBytes, metrics: m, close: closeTx,
		byID: map[string]*list.Element{}, order: list.New(),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go s.sweep()
	return s
}

// add takes ownership of t. When the store is full the oldest transactions make room: the
// newest request is the one most likely to still get its response.
func (s *store) add(t *transaction) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.close(t.tx)
		return false
	}
	t.at = time.Now()
	s.byID[t.id] = s.order.PushBack(t)
	s.bytes += t.size
	var out []*transaction
	for s.order.Len() > 1 && (s.order.Len() > s.maxCount || s.bytes > s.maxBytes) {
		out = append(out, s.remove(s.order.Front()))
	}
	s.mu.Unlock()
	s.metrics.evicted.Add(int64(len(out)))
	for _, o := range out {
		s.close(o.tx)
	}
	return true
}

// take hands out a transaction once. nil: unknown, already taken or expired.
func (s *store) take(id string) *transaction {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok || time.Since(e.Value.(*transaction).at) >= s.ttl {
		return nil // an expired one is left to the sweeper, which closes it
	}
	return s.remove(e)
}

func (s *store) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.order.Len()
}

// remove must be called with the lock held.
func (s *store) remove(e *list.Element) *transaction {
	t := s.order.Remove(e).(*transaction)
	delete(s.byID, t.id)
	s.bytes -= t.size
	return t
}

func (s *store) sweep() {
	defer close(s.done)
	tick := time.NewTicker(max(min(s.ttl/4, time.Second), time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			var out []*transaction
			s.mu.Lock()
			for e := s.order.Front(); e != nil && time.Since(e.Value.(*transaction).at) >= s.ttl; e = s.order.Front() {
				out = append(out, s.remove(e))
			}
			s.mu.Unlock()
			s.metrics.expired.Add(int64(len(out)))
			for _, o := range out {
				s.close(o.tx)
			}
		}
	}
}

// shutdown closes everything that is left; later additions are closed at once.
func (s *store) shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.done
		return
	}
	s.closed = true
	var out []*transaction
	for s.order.Len() > 0 {
		out = append(out, s.remove(s.order.Front()))
	}
	s.mu.Unlock()
	close(s.stop)
	<-s.done
	for _, o := range out {
		s.close(o.tx)
	}
}
