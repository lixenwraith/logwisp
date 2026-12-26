package core

import (
	"iter"
	"sync/atomic"
	"time"
)

// Receipt tells a source what became of a batch it published. The entries carry
// it, and whoever ends an entry's way settles it: a sink that can say (CapConfirm)
// once the entry is written or delivered, the pipeline for one left out on
// purpose, handed to a sink that cannot say, or lost. Nil, which most entries
// carry, takes every call.
type Receipt struct {
	left atomic.Int64 // entries to settle, each once for every sink it goes to
	lost atomic.Bool  // one of them was
	run  *Run
	done func(delivered bool)

	// Until is when a peer stops waiting for the answer, zero where the source
	// can read its input again: a sink sends such a batch at once and says lost
	// at a first failure, where it holds the others' until it can deliver them
	Until time.Time
}

// Run is a row of receipts whose entries are to arrive in their order. Once a
// part of it is lost the source sends all from there again, so nothing more of
// it is to be delivered: that would arrive ahead of what was lost.
type Run struct{ broken atomic.Bool }

// NewReceipt answers for n entries of run: once every one is settled, done runs
// on the goroutine that settled the last, with whether none was lost
func NewReceipt(run *Run, n int, done func(delivered bool)) *Receipt {
	r := &Receipt{run: run, done: done}
	r.left.Store(int64(n))
	return r
}

// Add has the receipt answer for n more, while some are left to settle
func (r *Receipt) Add(n int) {
	if r != nil {
		r.left.Add(int64(n))
	}
}

// Settle says of n entries that they are delivered, or left out on purpose, or
// that they are lost
func (r *Receipt) Settle(n int, delivered bool) {
	if r == nil {
		return
	}
	if !delivered {
		r.lost.Store(true)
		r.run.broken.Store(true)
	}
	if r.left.Add(-int64(n)) == 0 {
		r.done(!r.lost.Load())
	}
}

// Gate answers for n of r's entries on their way to one sink: of r's run, and
// waited for as long. Whoever made it hears what became of them, and settles r.
func (r *Receipt) Gate(n int, done func(delivered bool)) *Receipt {
	g := NewReceipt(r.run, n, done)
	g.Until = r.Until
	return g
}

// GiveUp is the source's: it waits no longer, and will send the batch again
func (r *Receipt) GiveUp() { r.run.broken.Store(true) }

// Urgent reports whether a peer waits for the answer
func (r *Receipt) Urgent() bool { return r != nil && !r.Until.IsZero() }

// Lost reports that the entries are to be delivered no more, as they, or some
// before them in their run, come again
func (r *Receipt) Lost() bool { return r != nil && r.run.broken.Load() }

// Share has the events' receipts answer for each of the sinks that dispatch
// offers them to, and reports whether any event carries one, and when the
// first of the peers that wait for theirs stops waiting, zero where none does
func Share(events []TransportEvent, sinks int) (asked bool, until time.Time) {
	for r, n := range runs(events) {
		asked = asked || r != nil
		if r.Urgent() && (until.IsZero() || r.Until.Before(until)) {
			until = r.Until
		}
		r.Add(n * (sinks - 1))
	}
	return asked, until
}

// Settle settles the events' receipts
func Settle(events []TransportEvent, delivered bool) {
	for r, n := range runs(events) {
		r.Settle(n, delivered)
	}
}

// runs gives each receipt with how many events in a row carry it: a batch costs
// an atomic operation a receipt, not one an entry
func runs(events []TransportEvent) iter.Seq2[*Receipt, int] {
	return func(yield func(*Receipt, int) bool) {
		for i := 0; i < len(events); {
			r, n := events[i].Entry.Receipt, 1
			for i+n < len(events) && events[i+n].Entry.Receipt == r {
				n++
			}
			if !yield(r, n) {
				return
			}
			i += n
		}
	}
}
