package core

import (
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"
)

// A receipt answers once, when the last of its entries is settled for the last
// of the sinks, whatever goroutines settle them in whatever order, and says
// delivered only where none was lost; entries without one cost nothing
func TestAReceiptAnswersOnceAllItsEntriesAreSettled(t *testing.T) {
	const entries, sinks = 40, 3
	for _, lose := range []int{-1, 0, entries*sinks - 1} {
		var answers []bool // appended by one goroutine, the last to settle
		run := new(Run)
		r := NewReceipt(run, entries, func(delivered bool) { answers = append(answers, delivered) })
		events := make([]TransportEvent, 0, 2*entries)
		for range entries {
			events = append(events, TransportEvent{Entry: LogEntry{Receipt: r}}, TransportEvent{})
		}
		if asked, _ := Share(events[1:2], sinks); asked {
			t.Fatal("events no source asks after are told as asked after")
		}
		if asked, until := Share(events, sinks); !asked || !until.IsZero() {
			t.Fatalf("asked %v, a peer waiting until %v, of a source that can wait", asked, until)
		}
		var settled []int
		for i := range entries * sinks {
			settled = append(settled, i)
		}
		rand.Shuffle(len(settled), func(i, j int) { settled[i], settled[j] = settled[j], settled[i] })
		var wg sync.WaitGroup
		for part := range slices.Chunk(settled, 7) {
			wg.Go(func() {
				for _, i := range part {
					Settle(events[2*(i%entries):2*(i%entries)+2], i != lose)
				}
			})
		}
		wg.Wait()
		if !slices.Equal(answers, []bool{lose < 0}) {
			t.Fatalf("losing %d: answered %v", lose, answers)
		}
		if next := NewReceipt(run, 1, nil); next.Lost() != (lose >= 0) {
			t.Fatalf("losing %d: the receipts after it in the run: lost %v", lose, next.Lost())
		}
	}
	// Of the peers that wait, the first to give up is when a wait for them ends
	soon, later := time.Now().Add(time.Second), time.Now().Add(time.Minute)
	var events []TransportEvent
	for _, until := range []time.Time{later, {}, soon} {
		r := NewReceipt(new(Run), 1, func(bool) {})
		r.Until = until
		events = append(events, TransportEvent{Entry: LogEntry{Receipt: r}})
	}
	if _, until := Share(events, 1); !until.Equal(soon) {
		t.Fatalf("the wait ends at %v, want %v", until, soon)
	}
}
