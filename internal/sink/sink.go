package sink

import (
	"context"
	"maps"
	"time"

	"github.com/lixenwraith/logwisp/internal/core"
)

// Sink represents an output data stream.
type Sink interface {
	// Capabilities returns a slice of supported Sink capabilities
	Capabilities() []core.Capability

	// Input returns the queue the pipeline offers this sink's transport
	// events to, a batch at a time.
	Input() *core.Queue[core.TransportEvent]

	// Start begins processing transport events.
	Start(ctx context.Context) error

	// Stop gracefully shuts down the sink.
	Stop()

	// GetStats returns sink statistics.
	GetStats() SinkStats
}

// SinkStats contains statistics about a sink.
type SinkStats struct {
	ID                string
	Type              string
	TotalProcessed    uint64
	ActiveConnections int64
	StartTime         time.Time
	LastProcessed     time.Time
	Details           map[string]any
}

// FlushBound is how long a network sink's Stop gives what is queued to reach
// its clients or its downstream: its write or request timeout, at most
// core.SinkFlushTimeout, which a reload also waits out for a stalled peer.
func FlushBound(writeTimeout time.Duration) time.Duration {
	if writeTimeout > 0 && writeTimeout < core.SinkFlushTimeout {
		return writeTimeout
	}
	return core.SinkFlushTimeout
}

// FlushContext is ctx ending FlushBound(timeout) after done closes: a sink
// that dials runs its loop under it, so Stop leaves its queue that long.
func FlushContext(ctx context.Context, done <-chan struct{}, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-done:
			select {
			case <-time.After(FlushBound(timeout)):
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
		cancel()
	}()
	return ctx, cancel
}

// Loop is a sink's processing loop: write takes the events queued in input
// until ctx ends or done closes, then what is still queued, so that it
// arrives; false from write leaves the rest.
func Loop(ctx context.Context, done <-chan struct{}, input *core.Queue[core.TransportEvent], write func([]core.TransportEvent) bool) {
	var events []core.TransportEvent
	take := func() bool {
		events = Take(input, events)
		return len(events) > 0 && write(events)
	}
	for {
		select {
		case <-input.Ready():
			take()
		case <-ctx.Done():
			for take() {
			}
			return
		case <-done:
			for take() {
			}
			return
		}
	}
}

// Take empties input into events, which it reuses: a sink takes all that is
// queued at once, so a burst past the queue finds it empty again while the
// sink still writes, and a sink that cannot make the pipeline wait drops less
// of the burst.
func Take(input *core.Queue[core.TransportEvent], events []core.TransportEvent) []core.TransportEvent {
	clear(events) // the payloads written are not held for the next
	events, _ = input.Take(events[:0], 0)
	return events
}

// Batches writes the items' lines, as many at once as stay within
// core.SinkWriteBatchBytes and one at least: add appends an item's line to the
// buffer, or nothing for an item to leave out, and write takes each batch with
// how many lines it holds. False from write ends it there, the rest unwritten.
// The buffer comes back to reuse, a long entry's let go.
func Batches[T any](buf []byte, items []T, add func([]byte, T) []byte, write func(batch []byte, lines int) bool) ([]byte, bool) {
	buf = buf[:0]
	lines := 0
	for _, item := range items {
		mark := len(buf)
		if buf = add(buf, item); len(buf) == mark {
			continue
		}
		if len(buf) > core.SinkWriteBatchBytes && lines > 0 {
			if !write(buf[:mark], lines) {
				return kept(buf), false
			}
			buf, lines = append(buf[:0], buf[mark:]...), 0
		}
		lines++
	}
	if lines > 0 && !write(buf, lines) {
		return kept(buf), false
	}
	return kept(buf), true
}

// Bytes appends a payload as it is: Batches' add for payloads
func Bytes(dst, payload []byte) []byte { return append(dst, payload...) }

// kept is a batch buffer to reuse, or nil past four batches' size: a long
// entry's buffer is not held for the next
func kept(buf []byte) []byte {
	if cap(buf) > 4*core.SinkWriteBatchBytes {
		return nil
	}
	return buf[:0]
}

// Drain takes the payloads queued in input: a network sink's last events,
// which each client then writes on its own.
func Drain(input *core.Queue[core.TransportEvent]) [][]byte {
	events, _ := input.Take(nil, 0)
	tail := make([][]byte, len(events))
	for i := range events {
		tail[i] = events[i].Payload
	}
	return tail
}

// Shrunk is m rebuilt once it holds under a quarter of peak, the most it held
// since it was built, with the peak that goes with it: a map keeps its
// largest table, which a broker's walk over its clients pays for every event
func Shrunk[K comparable, V any](m map[K]V, peak int) (map[K]V, int) {
	if len(m) < peak/4 {
		return maps.Collect(maps.All(m)), len(m)
	}
	return m, peak
}
