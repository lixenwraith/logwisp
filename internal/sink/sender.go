package sink

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/core"

	"github.com/lixenwraith/log"
)

// ErrLogin marks a failure that a new login mends: the source refused the
// token, or shows another certificate than the one its login was bound to
var ErrLogin = errors.New("login no longer valid")

// Send delivers one batch of entry lines: nil once the source has it. A
// transient failure may pass at a later try, any other is the source's refusal
// of the batch for good. It returns by until where that is set.
type Send func(ctx context.Context, body []byte, until time.Time) (transient bool, err error)

// share is how many of a batch's entries carry a receipt
type share struct {
	receipt *core.Receipt
	n       int
}

// job is a batch on its way: its lines, and whose they are
type job struct {
	body   []byte
	count  int64
	shares []share
	urgent bool
}

// Sender is a chain sink's delivery, whatever carries it: it batches the
// entries queued, holds a batch until its source answers, trying again with
// backoff, and settles the receipts. Its fields are set before Run, which one
// goroutine calls.
type Sender struct {
	Component, Target string // for its log lines
	Node, ID          string // stamped on entries that carry neither
	Input             *core.Queue[core.TransportEvent]
	Logger            *log.Logger
	Send              Send
	Delivered         func() // after each batch the source took

	MaxCount, MaxBytes     int64
	Interval               time.Duration // a partial batch waits so long for more; zero sends what is queued at once
	Timeout                time.Duration // of one try
	BackoffMin, BackoffMax time.Duration
	Waits                  bool          // a full queue holds the pipeline (on_full = "wait")
	WaitTimeout            time.Duration // for so long while nothing is delivered; zero, without end

	// Run's goroutine builds a batch, the deliverer's has the one before on its
	// way: refusals and retryAt are the deliverer's
	batch    []byte
	count    int64
	shares   []share // the batch's entries whose source asks after them
	urgent   bool    // a peer waits for the batch's entries, which go alone
	enc      *chain.Encoder
	jobs     chan job
	refusals int // tries in a row that failed a batch a peer waits for
	retryAt  time.Time

	mu       sync.Mutex  // of the four below, which the release's timer reads
	failing  bool        // the last try failed: no answer since
	outage   int         // counts those times, so that a late timer knows its own is over
	release  *time.Timer // lets the pipeline go on once one lasted WaitTimeout
	released bool

	processed, sent, failed, dropped, synthesized, oversized atomic.Uint64
	last                                                     core.AtomicTime
}

// Run batches and delivers what is queued until done closes, then what is left
// within FlushBound: a try or backoff in flight then ends, and each later batch
// is lost at once. One batch is built while the one before is on its way, so
// that this end encodes while the other decodes.
func (s *Sender) Run(ctx context.Context, done <-chan struct{}) {
	ctx, cancel := FlushContext(ctx, done, s.Timeout)
	defer cancel()
	s.enc = chain.NewEncoder()
	s.jobs = make(chan job)
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		defer s.answered()
		for j := range s.jobs {
			s.deliver(ctx, j)
		}
	}()
	defer func() {
		close(s.jobs)
		<-delivered
	}()

	var tick <-chan time.Time
	if s.Interval > 0 {
		ticker := time.NewTicker(s.Interval)
		defer ticker.Stop()
		tick = ticker.C
	}
	var events []core.TransportEvent
	take := func() bool {
		events = Take(s.Input, events)
		for _, event := range events {
			// What a peer waits for goes alone: a batch held and tried again
			// would deliver it after its peer was told that it is lost
			if s.count > 0 && event.Entry.Receipt.Urgent() != s.urgent {
				s.flush()
			}
			if s.add(event) {
				s.flush()
			}
		}
		if s.count > 0 && (s.urgent || s.Interval == 0) { // nothing fuller is waited for
			s.flush()
		}
		return len(events) > 0
	}
	for {
		select {
		case <-tick:
			if s.count > 0 {
				s.flush()
			}
		case <-s.Input.Ready():
			take()
		case <-done:
			for take() {
			}
			if s.count > 0 {
				s.flush()
			}
			return
		}
	}
}

// add serializes one event into the pending batch; true once it is full. An
// entry no source would take is left out, however often it came again.
func (s *Sender) add(event core.TransportEvent) bool {
	receipt := event.Entry.Receipt
	if receipt.Lost() {
		receipt.Settle(1, false) // it comes again with the rest of its batch
		return false
	}
	entry, synthesized := chain.EntryFromEvent(event, s.Node, s.ID)
	if synthesized {
		s.synthesized.Add(1)
	}
	batch, err := s.enc.Append(s.batch, entry)
	if err != nil {
		if errors.Is(err, chain.ErrEntryTooLong) {
			s.oversized.Add(1)
		} else {
			s.Logger.Error("msg", "Failed to marshal chain entry", "component", s.Component, "error", err)
		}
		receipt.Settle(1, true)
		return false
	}
	s.batch = batch
	if s.count++; s.count == 1 {
		s.urgent = receipt.Urgent()
	}
	if receipt != nil {
		if last := len(s.shares) - 1; last >= 0 && s.shares[last].receipt == receipt {
			s.shares[last].n++
		} else {
			s.shares = append(s.shares, share{receipt, 1})
		}
	}
	return s.count >= s.MaxCount || int64(len(s.batch)) >= s.MaxBytes
}

// flush hands the pending batch to the deliverer, once that has taken the one
// before
func (s *Sender) flush() {
	s.jobs <- job{bytes.Clone(s.batch), s.count, s.shares, s.urgent}
	s.batch, s.count, s.shares, s.urgent = s.batch[:0], 0, nil, false
}

// deliver sends a batch, retrying with backoff until shutdown ends it. A
// refusal for good drops it, whoever asks after it: no later try would be
// answered otherwise. A peer waiting for the answer is told at the first
// failure, to send the batch again itself, and waited for no longer than it waits.
func (s *Sender) deliver(ctx context.Context, j job) {
	body, count, unasked, shares, urgent := j.body, j.count, j.count, j.shares, j.urgent
	var until time.Time
	for _, sh := range shares {
		unasked -= int64(sh.n)
		if u := sh.receipt.Until; urgent && (until.IsZero() || u.Before(until)) {
			until = u
		}
	}
	if urgent && time.Now().Before(s.retryAt) { // its source failed a moment ago: not asked yet
		settle(shares, false)
		return
	}

	failures, relogin := 0, false
	for {
		if failures > 0 && !relogin && !s.wait(ctx, failures) {
			break
		}
		transient, err := s.Send(ctx, body, until)
		if err == nil {
			s.sent.Add(1)
			s.processed.Add(uint64(count))
			s.last.Store(time.Now())
			if s.Delivered != nil {
				s.Delivered()
			}
			s.refusals = 0
			s.answered()
			settle(shares, true)
			return
		}
		s.failed.Add(1)
		// The backoff is for a peer that does not answer: this one asks for a
		// login, and gets the batch with it, once
		if relogin = errors.Is(err, ErrLogin) && !relogin && ctx.Err() == nil; relogin {
			s.Logger.Info("msg", "Chain login no longer valid, logging in again",
				"component", s.Component, "target", s.Target, "error", err)
			continue
		}
		switch {
		case !transient:
			s.dropped.Add(1)
			s.answered()
			s.Logger.Error("msg", "Chain batch rejected, dropping",
				"component", s.Component, "target", s.Target, "entries", count, "error", err)
			settle(shares, true) // left out: its senders would send it to the same answer
			return
		case urgent:
			s.refusals++
			s.retryAt = time.Now().Add(s.backoff(s.refusals))
			s.unanswered()
			settle(shares, false)
			s.Logger.Warn("msg", "Chain batch not delivered, left to its senders",
				"component", s.Component, "target", s.Target, "entries", count, "error", err)
			return
		}
		if ctx.Err() != nil {
			break
		}
		failures++
		s.unanswered()
		s.Logger.Warn("msg", "Chain batch delivery failed",
			"component", s.Component, "target", s.Target, "attempt", failures, "error", err)
	}
	settle(shares, false)
	if unasked == 0 {
		s.Logger.Info("msg", "Chain batch undelivered on shutdown, its source keeps it",
			"component", s.Component, "target", s.Target, "entries", count)
		return
	}
	s.dropped.Add(1)
	s.Logger.Warn("msg", "Chain batch dropped on shutdown",
		"component", s.Component, "target", s.Target, "entries", unasked)
}

func settle(shares []share, delivered bool) {
	for _, sh := range shares {
		sh.receipt.Settle(sh.n, delivered)
	}
}

// unanswered notes a try that failed. A sink that holds its pipeline lets it
// go once nothing was answered for WaitTimeout: its queue then drops as any
// other, so an outage costs the pipeline that long and no longer.
func (s *Sender) unanswered() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failing {
		return
	}
	s.failing = true
	s.outage++
	if outage := s.outage; s.Waits && s.WaitTimeout > 0 {
		s.release = time.AfterFunc(s.WaitTimeout, func() { s.letGo(outage) })
	}
}

func (s *Sender) letGo(outage int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failing || s.outage != outage {
		return
	}
	s.released = true
	s.Input.Hold(false)
	s.Logger.Warn("msg", "Chain sink delivers nothing: its pipeline goes on without it, and its full queue drops",
		"component", s.Component, "target", s.Target, "waited", s.WaitTimeout)
}

// answered notes that the source answered, and has the pipeline wait again
// for a sink that let it go
func (s *Sender) answered() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failing {
		return
	}
	s.failing = false
	if s.release != nil {
		s.release.Stop()
		s.release = nil
	}
	if s.released {
		s.released = false
		s.Input.Hold(true)
		s.Logger.Info("msg", "Chain sink delivers again: its pipeline waits for it",
			"component", s.Component, "target", s.Target)
	}
}

// wait sleeps for the backoff of so many failures, interruptible by shutdown
func (s *Sender) wait(ctx context.Context, failures int) bool {
	timer := time.NewTimer(s.backoff(failures))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Sender) backoff(failures int) time.Duration {
	return chain.BackoffDelay(s.BackoffMin, s.BackoffMax, failures)
}

// Processed is how many entries the source took, and when the last
func (s *Sender) Processed() (uint64, time.Time) { return s.processed.Load(), s.last.Load() }

// Stats are the sender's counters, under the keys both chain sinks report
func (s *Sender) Stats() map[string]any {
	return map[string]any{
		"batches_sent":    s.sent.Load(),
		"request_errors":  s.failed.Load(),
		"dropped_batches": s.dropped.Load(),
		"synthesized":     s.synthesized.Load(),
		"oversized":       s.oversized.Load(),
	}
}
