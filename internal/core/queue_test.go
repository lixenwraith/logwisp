package core

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// A queue hands back what it was given in order, across batches of any size,
// the growth of its ring and the wrap of its ends
func TestQueueKeepsOrder(t *testing.T) {
	q := NewQueue[int](1000)
	var got, want, batch []int
	next := 0
	for round := range 200 {
		batch = batch[:0]
		for range round%37 + 1 {
			batch = append(batch, next)
			next++
		}
		if !q.Offer(batch...) {
			t.Fatalf("round %d: a queue of %d refused a batch", round, q.Len())
		}
		want = append(want, batch...)
		got, _ = q.Take(got, round%29+1)
	}
	got, more := q.Take(got, 0)
	if !slices.Equal(got, want) || !more || q.Len() != 0 {
		t.Fatalf("took %d of %d in order %v, more %v, %d left", len(got), len(want), slices.Equal(got, want), more, q.Len())
	}
}

// A batch that finds room is queued whole, past the limit, and one that
// finds the queue full is refused whole: Offer never waits
func TestOfferQueuesABatchWholeOrNotAtAll(t *testing.T) {
	q := NewQueue[int](4)
	if !q.Offer(1, 2, 3) || !q.Offer(4, 5, 6) || q.Len() != 6 {
		t.Fatalf("a queue under its limit refused a batch: holds %d", q.Len())
	}
	if q.Offer(7) || q.Len() != 6 {
		t.Fatalf("a full queue took an item: holds %d", q.Len())
	}
	if got, _ := q.Take(nil, 2); !slices.Equal(got, []int{1, 2}) || q.Offer(7) {
		t.Fatalf("took %v; a queue at its limit took an item", got)
	}
}

// A full queue's taker gets one turn before a batch is refused: a taker that
// the batch before woke, and that has not run yet, takes a burst of batches,
// all but the few the scheduler ran out of turn. Without the turn it gets the
// first alone. A queue nobody takes from still refuses, without a wait.
func TestOfferGivesAFullQueuesTakerOneTurn(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1)) // the taker runs only when given a turn
	q, taken := NewQueue[int](1), make(chan int, 1)
	go func() {
		n := 0
		var got []int
		for range q.Ready() {
			var more bool
			got, more = q.Take(got[:0], 0)
			if n += len(got); !more {
				taken <- n
				return
			}
		}
	}()
	for i := range 100 {
		q.Offer(i)
	}
	q.Close()
	if n := <-taken; n < 80 {
		t.Fatalf("a taker ready to run got %d of 100 batches", n)
	}
	stalled := NewQueue[int](1)
	if !stalled.Offer(1) || stalled.Offer(2) {
		t.Fatal("a queue nobody takes from took a batch past its limit")
	}
}

// Put waits while the queue is full, and gives up when stop closes, PutBy at
// its time too; with room either queues though stop is closed already
func TestPutWaitsForRoomUntilStop(t *testing.T) {
	q, stop := NewQueue[int](1), make(chan struct{})
	q.Offer(1)
	put := make(chan bool)
	go func() { put <- q.Put(stop, 2) }()
	select {
	case <-put:
		t.Fatal("Put did not wait on a full queue")
	case <-time.After(20 * time.Millisecond):
	}
	if got, _ := q.Take(nil, 0); !slices.Equal(got, []int{1}) || !<-put {
		t.Fatalf("took %v; the waiting Put was not queued once there was room", got)
	}
	go func() { put <- q.Put(stop, 3) }()
	close(stop)
	if <-put {
		t.Fatal("Put queued into a full queue as stop closed")
	}
	q.Take(nil, 0)
	if !q.Put(stop, 4) {
		t.Fatal("Put refused a queue with room because stop was closed")
	}
	start := time.Now()
	if q.PutBy(nil, start.Add(30*time.Millisecond), 5) || time.Since(start) < 30*time.Millisecond {
		t.Fatalf("PutBy into a full queue did not wait for its time: back after %v", time.Since(start))
	}
	go func() { put <- q.PutBy(nil, time.Now().Add(time.Minute), 6) }()
	time.Sleep(10 * time.Millisecond)
	if got, _ := q.Take(nil, 0); !slices.Equal(got, []int{4}) || !<-put {
		t.Fatalf("took %v; the waiting PutBy was not queued once there was room", got)
	}
}

// Close ends a waiting Put and refuses later items; Take gives what was
// queued, then reports the end, and Ready keeps its token for it
func TestCloseEndsTheQueueOnceItIsTaken(t *testing.T) {
	q := NewQueue[int](1)
	q.Offer(1)
	put := make(chan bool)
	go func() { put <- q.Put(nil, 2) }()
	time.Sleep(10 * time.Millisecond)
	q.Close()
	if <-put || q.Offer(3) {
		t.Fatal("a closed queue took an item")
	}
	<-q.Ready()
	if got, more := q.Take(nil, 0); !slices.Equal(got, []int{1}) || more {
		t.Fatalf("took %v, more %v", got, more)
	}
	<-q.Ready()
	if got, more := q.Take(nil, 0); len(got) != 0 || more {
		t.Fatalf("an ended queue gave %v, more %v", got, more)
	}
}

// Every item of several goroutines' Puts reaches the one taker once, each
// goroutine's in its order, however small the queue: no wake is lost
func TestQueueLosesNothingBetweenManyPutsAndOneTake(t *testing.T) {
	const producers, each = 8, 5000
	q, stop := NewQueue[[2]int](3), make(chan struct{})
	var wg sync.WaitGroup
	for p := range producers {
		wg.Go(func() {
			for i := 0; i < each; {
				batch := make([][2]int, 0, 4)
				for range i%4 + 1 {
					batch = append(batch, [2]int{p, i})
					i++
				}
				q.Put(stop, batch...)
			}
		})
	}
	go func() { wg.Wait(); q.Close() }()
	last, got := [producers]int{}, 0
	for i := range last {
		last[i] = -1
	}
	var batch [][2]int
	for more := true; more; {
		select {
		case <-q.Ready():
		case <-time.After(5 * time.Second):
			t.Fatalf("no item for 5 s after %d of %d", got, producers*(each+3))
		}
		batch, more = q.Take(batch[:0], 5)
		for _, it := range batch {
			if it[1] != last[it[0]]+1 {
				t.Fatalf("producer %d: item %d after %d", it[0], it[1], last[it[0]])
			}
			last[it[0]], got = it[1], got+1
		}
	}
	for p, l := range last {
		if l < each-1 {
			t.Fatalf("producer %d: last item %d of %d", p, l, each)
		}
	}
}
