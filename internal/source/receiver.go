package source

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/core"
)

// BodiesInFlight is how many bodies of the largest size may be read at once,
// in bytes read whatever their number: each is held whole until it is queued
const BodiesInFlight = 64

// ErrBusy is a body read past the receiver's bound on bodies in flight
var ErrBusy = errors.New("ingest bodies in flight are over their bound")

// Receiver is a chain source's intake, whatever carries it: it queues a batch
// whole or refuses it for its sender to send again, and where the source
// confirms answers only once the pipeline's sink has the batch. Its fields
// are set before the first batch.
type Receiver struct {
	ConfirmTimeout time.Duration // a batch waits so long for its sink's answer, once asked to (Ask)
	MaxBody        int64         // the largest body, which bounds those read at once

	mu          sync.RWMutex
	stopped     bool // under mu: set before the subscriber queues close
	subscribers []*core.Queue[core.LogEntry]
	// publishing makes a batch's check for room and its publishing one step,
	// so batches checked at once cannot each take the room the other counted
	publishing sync.Mutex
	asks       bool
	inFlight   atomic.Int64 // bytes of the bodies read and not queued yet

	entries, dropped, parseErrors atomic.Uint64
	last                          core.AtomicTime
}

// Subscribe returns a queue of limit entries that every batch is published to
func (r *Receiver) Subscribe(limit int) *core.Queue[core.LogEntry] {
	r.mu.Lock()
	defer r.mu.Unlock()
	q := core.NewQueue[core.LogEntry](limit)
	r.subscribers = append(r.subscribers, q)
	return q
}

// Ask has a batch answered once the sink its entries' receipts go to has it;
// unasked, once the pipeline's queue took it
func (r *Receiver) Ask() { r.asks = true }

// Stop refuses every later batch and closes the queues
func (r *Receiver) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	for _, q := range r.subscribers {
		q.Close()
	}
}

// Body reads a batch's body from src, counting what it reads against the
// bound on bodies in flight until Release: past it Read fails with ErrBusy
func (r *Receiver) Body(src io.Reader) *Body { return &Body{src: src, r: r} }

// Body is a batch's body as it is read
type Body struct {
	src io.Reader
	r   *Receiver
	n   int64
}

func (b *Body) Read(p []byte) (int, error) {
	n, err := b.src.Read(p)
	b.n += int64(n)
	budget := int64(math.MaxInt64)
	if b.r.MaxBody <= math.MaxInt64/BodiesInFlight {
		budget = BodiesInFlight * b.r.MaxBody
	}
	if b.r.inFlight.Add(int64(n)) > budget {
		return n, ErrBusy
	}
	return n, err
}

// Release frees the body's share of the bound, once
func (b *Body) Release() {
	b.r.inFlight.Add(-b.n)
	b.n = 0
}

// TooLong reports whether a line of body is one a chain source refuses
func TooLong(body []byte) bool {
	for line := range bytes.Lines(body) {
		if len(bytes.TrimSuffix(line, []byte{'\n'})) >= core.MaxLogEntryBytes {
			return true
		}
	}
	return false
}

// Deadline is ctx ending when a batch that came now is waited for no longer,
// where the source confirms
func (r *Receiver) Deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if !r.asks {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, r.ConfirmTimeout)
}

// Pending is a queued batch whose answer is awaited; nil where none is
type Pending struct {
	receipt *core.Receipt
	answer  chan bool
}

// Wait is why the batch is refused after all, "" once its sink has it: at the
// end of ctx what is not written yet need not be, as its sender sends it again
func (p *Pending) Wait(ctx context.Context) (refusal string) {
	if p == nil {
		return ""
	}
	select {
	case delivered := <-p.answer:
		if !delivered {
			return "a sink could not write it"
		}
		return ""
	case <-ctx.Done():
		p.receipt.GiveUp()
		return "the sinks did not write it in time"
	}
}

// Queue publishes a batch's entries, or says why it is refused, which its
// sender answers by sending it again. Where the source confirms they carry a
// receipt, whose answer Wait gives. Only a batch larger than the queue waits
// for room, until ctx ends, and under no lock.
func (r *Receiver) Queue(ctx context.Context, body []byte, connNode string, trustEntryNode bool) (accepted int, pending *Pending, refusal string) {
	// A caller can outlive Stop: past it the queues are closed
	r.mu.RLock()
	stopped, subscribers := r.stopped, r.subscribers
	r.mu.RUnlock()
	if stopped {
		return 0, nil, "the source is stopping"
	}
	lines := bytes.Count(body, []byte{'\n'})
	if len(body) > 0 && body[len(body)-1] != '\n' {
		lines++
	}
	// A batch the pipeline cannot take whole is refused, so the edge holds it.
	// One larger than the queue is taken as it fits: as room comes where its
	// sender hears what became of it, else as much as there is
	waits := r.asks && !fits(subscribers, lines)
	if !waits {
		r.publishing.Lock()
		defer r.publishing.Unlock()
		if !room(subscribers, lines) {
			return 0, nil, "the pipeline is full"
		}
	}
	var receipt *core.Receipt
	if r.asks {
		pending = &Pending{answer: make(chan bool, 1)}
		// One is this function's, so that no answer comes before all are published
		receipt = core.NewReceipt(new(core.Run), 1, func(delivered bool) { pending.answer <- delivered })
		receipt.Until, _ = ctx.Deadline()
		pending.receipt = receipt
		defer receipt.Settle(1, true)
	}
	var entry core.LogEntry
	entries := make([]core.LogEntry, 0, min(lines, core.BatchEntries))
	for line := range bytes.Lines(body) {
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		if err := chain.DecodeEntry(&entry, line, connNode, trustEntryNode); err != nil {
			// Content error within a clean transfer: skip line, keep batch
			r.parseErrors.Add(1)
			continue
		}
		accepted++
		entry.Receipt = receipt
		if entries = append(entries, entry); len(entries) == core.BatchEntries {
			r.publish(ctx, subscribers, entries, receipt, waits)
			entries = entries[:0]
		}
	}
	r.publish(ctx, subscribers, entries, receipt, waits)
	return accepted, pending, ""
}

// room reports whether every queue takes n entries more, or could never hold
// them; the receiver's publishing is locked
func room(subscribers []*core.Queue[core.LogEntry], n int) bool {
	for _, q := range subscribers {
		if free := q.Limit() - q.Len(); free < n && n <= q.Limit() {
			return false
		}
	}
	return true
}

// fits reports whether every queue could hold n entries at once
func fits(subscribers []*core.Queue[core.LogEntry], n int) bool {
	for _, q := range subscribers {
		if n > q.Limit() {
			return false
		}
	}
	return true
}

// publish queues entries for all subscribers. What finds no room is dropped
// and counted, or, with a receipt, lost; waits has it wait for room until ctx
// ends first.
func (r *Receiver) publish(ctx context.Context, subscribers []*core.Queue[core.LogEntry], entries []core.LogEntry, receipt *core.Receipt, waits bool) {
	if len(entries) == 0 {
		return
	}
	r.entries.Add(uint64(len(entries)))
	r.last.Store(entries[len(entries)-1].Time)

	receipt.Add(len(entries) * len(subscribers))
	for _, q := range subscribers {
		taken := false
		switch {
		case receipt.Lost():
		case waits:
			taken = q.Put(ctx.Done(), entries...)
		default:
			taken = q.Offer(entries...)
		}
		switch {
		case taken:
		case receipt != nil:
			receipt.Settle(len(entries), false)
		default:
			r.dropped.Add(uint64(len(entries)))
		}
	}
}

// Counts are the entries taken, those dropped at a full queue, and the lines
// that would not decode; Last is the newest entry's time
func (r *Receiver) Counts() (entries, dropped, parseErrors uint64) {
	return r.entries.Load(), r.dropped.Load(), r.parseErrors.Load()
}

func (r *Receiver) Last() time.Time { return r.last.Load() }

// Held is how many bytes of bodies are read and not queued yet
func (r *Receiver) Held() int64 { return r.inFlight.Load() }
