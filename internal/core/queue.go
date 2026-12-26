package core

import (
	"runtime"
	"sync"
	"time"
)

// BatchEntries is the most entries a source publishes, and the pipeline takes
// and offers its sinks, at once: a burst is bounded work for each, and a queue
// is past its limit by no more than this
const BatchEntries = 256

// Queue is a bounded FIFO between two stages of a pipeline, filled and
// emptied a batch at a time: a burst costs each end one lock a batch, where a
// channel costs one an entry, fought over from another core. Any goroutine
// puts; one takes.
type Queue[T any] struct {
	mu      sync.Mutex
	ring    []T // grown as it fills, never past the limit and one batch
	head, n int
	limit   int
	waiting int  // Puts waiting for room
	woken   bool // ready holds a token no Take has answered yet
	closed  bool
	free    bool // no Put waits: its taker takes nothing for now (Hold)
	ready   chan struct{}
	room    chan struct{}
}

// NewQueue returns a queue that is full once it holds limit items
func NewQueue[T any](limit int) *Queue[T] {
	return &Queue[T]{limit: max(limit, 1), ready: make(chan struct{}, 1), room: make(chan struct{}, 1)}
}

// Offer queues items unless the queue is full or closed, and never waits. A
// batch that finds room is queued whole, so a taker that keeps up loses none
// of it: the queue holds one batch past its limit at most. A full queue's
// taker gets one turn to empty it first: the batch before woke it, and may
// have come before it ran, where a channel's entries came one by one.
func (q *Queue[T]) Offer(items ...T) bool {
	q.mu.Lock()
	ok := q.add(items)
	full := !ok && !q.closed
	q.mu.Unlock()
	if full {
		runtime.Gosched()
		q.mu.Lock()
		ok = q.add(items)
		q.mu.Unlock()
	}
	return ok
}

// Put is Offer that waits while the queue is full, until stop closes: room
// comes first, so a closed stop loses nothing a queue with room would take
func (q *Queue[T]) Put(stop <-chan struct{}, items ...T) bool {
	return q.put(stop, time.Time{}, items)
}

// PutBy is Put that waits no later than by
func (q *Queue[T]) PutBy(stop <-chan struct{}, by time.Time, items ...T) bool {
	return q.put(stop, by, items)
}

func (q *Queue[T]) put(stop <-chan struct{}, by time.Time, items []T) bool {
	var late <-chan time.Time // made at the first wait: a put finds room as a rule
	q.mu.Lock()
	for !q.add(items) {
		if q.closed || q.free {
			q.pass()
			q.mu.Unlock()
			return false
		}
		q.waiting++
		q.mu.Unlock()
		if late == nil && !by.IsZero() {
			timer := time.NewTimer(time.Until(by))
			defer timer.Stop()
			late = timer.C
		}
		given := false
		select {
		case <-q.room:
			given = true
		case <-stop:
		case <-late:
		}
		q.mu.Lock()
		q.waiting--
		if !given {
			q.mu.Unlock()
			return false
		}
	}
	q.pass()
	q.mu.Unlock()
	return true
}

// add queues items when the queue has room; q.mu is held
func (q *Queue[T]) add(items []T) bool {
	if q.closed || q.n >= q.limit && len(items) > 0 {
		return false
	}
	if need := q.n + len(items); need > len(q.ring) {
		ring := make([]T, max(need, min(2*len(q.ring), q.limit), 16))
		k := copy(ring, q.ring[q.head:min(q.head+q.n, len(q.ring))])
		copy(ring[k:q.n], q.ring)
		q.ring, q.head = ring, 0
	}
	tail := (q.head + q.n) % len(q.ring)
	k := copy(q.ring[tail:], items)
	copy(q.ring, items[k:])
	if q.n += len(items); q.n > 0 {
		q.wake()
	}
	return true
}

// wake leaves the taker a token unless one waits there; q.mu is held
func (q *Queue[T]) wake() {
	if !q.woken {
		q.woken = true
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
}

// pass wakes a waiting Put when it has something to find: room, the end, or
// that none is waited for; q.mu is held
func (q *Queue[T]) pass() {
	if q.waiting > 0 && (q.n < q.limit || q.closed || q.free) {
		select {
		case q.room <- struct{}{}:
		default:
		}
	}
}

// Ready holds a token while items wait and once the queue is closed: the
// taker waits on it, then calls Take, which may find nothing
func (q *Queue[T]) Ready() <-chan struct{} { return q.ready }

// Take appends to dst the items queued, up to most when it is set, and
// reports whether more can come: false once the queue is closed and empty
func (q *Queue[T]) Take(dst []T, most int) ([]T, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	k := q.n
	if most > 0 {
		k = min(k, most)
	}
	if k > 0 {
		first := q.ring[q.head:min(q.head+k, len(q.ring))]
		rest := q.ring[:k-len(first)]
		dst = append(append(dst, first...), rest...)
		clear(first) // what was taken is not held for the garbage collector
		clear(rest)
		q.head, q.n = (q.head+k)%len(q.ring), q.n-k
	}
	q.woken = false
	if q.n > 0 || q.closed {
		q.wake()
	}
	q.pass()
	return dst, q.n > 0 || !q.closed
}

// Len is how many items wait
func (q *Queue[T]) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.n
}

// Limit is how many items fill the queue
func (q *Queue[T]) Limit() int { return q.limit }

// Hold has a Put wait while the queue is full, as it does unless told
// otherwise, or not: a taker that takes nothing for now lets the putters go,
// and those waiting give up
func (q *Queue[T]) Hold(wait bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.free = !wait
	q.pass()
}

// Close ends the queue: nothing more is queued, a waiting Put gives up, and
// Take reports the end once what was queued is taken
func (q *Queue[T]) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.wake()
	q.pass()
}
