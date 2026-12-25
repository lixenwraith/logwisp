package console

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

// init registers the component in plugin factory
func init() {
	if err := plugin.RegisterSource("console", NewConsoleSourcePlugin); err != nil {
		panic(fmt.Sprintf("failed to register console source: %v", err))
	}

}

// One reader serves the process: after a reload the new source continues
// where the old one stopped, and no line is read twice or lost. The reader
// hands over the lines of a read at once and waits for them to be taken, so
// a busy pipeline stops the reading of stdin, not its lines.
var stdin struct {
	once    sync.Once
	batches chan []string
	spare   chan []string // batches published, for the reader to fill again
	err     error         // set before batches closes

	turn   sync.Mutex // held by the source whose read loop runs
	unread []string   // lines the source before took and could not publish; turn's
}

func lines() <-chan []string {
	stdin.once.Do(func() {
		stdin.batches, stdin.spare = make(chan []string), make(chan []string, 2)
		go func() {
			stdin.err = readLines(os.Stdin, stdin.batches, stdin.spare)
			close(stdin.batches)
		}()
	})
	return stdin.batches
}

// readLines sends r's lines without their terminator (\n or \r\n), the last
// one too when unterminated, until the end of input: those a read completes
// together, core.BatchEntries at most. A line longer than
// core.MaxLogEntryBytes continues in the next one.
func readLines(r io.Reader, out chan<- []string, spare <-chan []string) error {
	const chunk = 64 << 10
	buf := make([]byte, 0, chunk) // what is read, from a line's start
	var batch []string
	flush := func() {
		if len(batch) > 0 {
			out <- batch
			batch = nil
		}
	}
	line := func(b []byte) {
		if batch == nil {
			select {
			case batch = <-spare:
			default:
				batch = make([]string, 0, core.BatchEntries)
			}
		}
		if batch = append(batch, string(b)); len(batch) == core.BatchEntries {
			flush()
		}
	}
	for {
		if len(buf) == cap(buf) { // a long line: room to read on
			buf = append(make([]byte, 0, 2*cap(buf)), buf...)
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		at := 0
		for {
			i := bytes.IndexByte(buf[at:], '\n')
			end := len(buf) // without its newline yet: what a line holds so far
			if i >= 0 {
				end = at + i
			}
			for end-at > core.MaxLogEntryBytes {
				line(buf[at : at+core.MaxLogEntryBytes])
				at += core.MaxLogEntryBytes
			}
			if i < 0 {
				break
			}
			if end > at && buf[end-1] == '\r' {
				line(buf[at : end-1])
			} else {
				line(buf[at:end])
			}
			at = end + 1
		}
		if err != nil && len(buf) > at {
			line(buf[at:])
			at = len(buf)
		}
		flush()
		if rest := len(buf) - at; rest == 0 && cap(buf) > chunk {
			buf = make([]byte, 0, chunk) // a long line's buffer is not kept
		} else {
			buf = buf[:copy(buf, buf[at:])]
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// next is the lines to publish next: those the source before left, or the
// reader's; false at the end of input, or once done closes
func next(done <-chan struct{}) ([]string, bool) {
	if batch := stdin.unread; batch != nil {
		stdin.unread = nil
		return batch, true
	}
	select {
	case batch, ok := <-lines():
		return batch, ok
	case <-done:
		return nil, false
	}
}

// ConsoleSource reads log entries from the standard input stream
type ConsoleSource struct {
	// Plugin identity and session management
	id      string
	proxy   *session.Proxy
	session *session.Session

	// Configuration
	config *config.ConsoleSourceOptions

	// Application
	subscribers []*core.Queue[core.LogEntry]
	logger      *log.Logger

	// Runtime
	done     chan struct{}
	stopOnce sync.Once
	begun    atomic.Bool // taken by Start, whose readLoop closes the subscribers, or by a Stop before it

	totalEntries   atomic.Uint64
	droppedEntries atomic.Uint64 // read, then cut off by Stop while the pipeline was full
	startTime      time.Time
	lastEntryTime  core.AtomicTime
	ended          atomic.Bool // standard input reached its end
}

// NewConsoleSourcePlugin creates a console source through plugin factory
func NewConsoleSourcePlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (source.Source, error) {
	opts, err := config.Decode[config.ConsoleSourceOptions]("source", "console", configMap)
	if err != nil {
		return nil, err
	}

	cs := &ConsoleSource{
		id:     id,
		proxy:  proxy,
		config: opts,
		done:   make(chan struct{}),
		logger: logger,
	}

	// Create session
	cs.session = proxy.CreateSession(
		"console_stdin",
		map[string]any{
			"instance_id": id,
			"type":        "console",
		},
	)

	cs.logger.Info("msg", "Console source initialized",
		"component", "console_source",
		"instance_id", id)

	return cs, nil
}

// Capabilities returns supported capabilities
func (s *ConsoleSource) Capabilities() []core.Capability {
	return []core.Capability{
		core.CapSessionAware, // Single console session
	}
}

// Subscribe returns a queue the source publishes its entries to
func (s *ConsoleSource) Subscribe() *core.Queue[core.LogEntry] {
	q := core.NewQueue[core.LogEntry](int(s.config.BufferSize))
	s.subscribers = append(s.subscribers, q)
	return q
}

// Start begins reading from the standard input.
func (s *ConsoleSource) Start() error {
	if !s.begun.CompareAndSwap(false, true) {
		return nil // stopped first
	}
	s.startTime = time.Now()
	go s.readLoop()

	// Update session activity
	s.proxy.UpdateActivity(s.session.ID)

	s.logger.Info("msg", "Console source started",
		"component", "console_source",
		"instance_id", s.id)
	return nil
}

// Stop signals the source to stop reading; readLoop closes the subscribers,
// or Stop does when Start never ran, so a pipeline's run loop ends either way
func (s *ConsoleSource) Stop() {
	s.stopOnce.Do(func() { close(s.done) })
	if s.begun.CompareAndSwap(false, true) {
		for _, q := range s.subscribers {
			q.Close()
		}
	}

	// Remove session
	if s.session != nil {
		s.proxy.RemoveSession(s.session.ID)
	}

	s.logger.Info("msg", "Console source stopped",
		"component", "console_source",
		"instance_id", s.id)
}

// GetStats returns the source's statistics
func (s *ConsoleSource) GetStats() source.SourceStats {
	lastEntry := s.lastEntryTime.Load()

	return source.SourceStats{
		ID:             s.id,
		Type:           "console",
		TotalEntries:   s.totalEntries.Load(),
		DroppedEntries: s.droppedEntries.Load(),
		StartTime:      s.startTime,
		LastEntryTime:  lastEntry,
		Details:        map[string]any{"ended": s.ended.Load()},
	}
}

// readLoop publishes stdin's lines until Stop or the end of input, then
// closes the subscribers' queues: it is their only publisher. Lines it took
// and Stop kept it from publishing are left to the next source's loop.
func (s *ConsoleSource) readLoop() {
	stdin.turn.Lock()
	defer stdin.turn.Unlock()
	defer func() {
		for _, q := range s.subscribers {
			q.Close()
		}
	}()
	var entries []core.LogEntry
	for {
		batch, ok := next(s.done)
		select {
		case <-s.done:
			stdin.unread = batch
			return
		default:
		}
		if !ok {
			s.ended.Store(true)
			if stdin.err != nil {
				s.logger.Error("msg", "Failed to read standard input",
					"component", "console_source",
					"instance_id", s.id,
					"error", stdin.err)
			}
			s.logger.Info("msg", "Standard input ended",
				"component", "console_source",
				"instance_id", s.id)
			return
		}
		entries = entries[:0]
		for _, line := range batch {
			if line == "" {
				continue
			}
			entries = append(entries, core.LogEntry{
				Time:    time.Now(),
				Source:  "console",
				Message: line,
				Level:   source.ExtractLogLevel(line),
				RawSize: int64(len(line)),
			})
		}
		s.proxy.UpdateActivity(s.session.ID)
		if !s.publish(entries) {
			stdin.unread = batch
			return
		}
		clear(entries) // the lines are the subscribers' now
		clear(batch)
		select {
		case stdin.spare <- batch[:0]:
		default:
		}
	}
}

// publish waits for every subscriber: stdin is pulled, so a full pipeline
// slows the reading instead of losing lines. False when Stop came before the
// first subscriber took the entries; a later one then counts them dropped.
func (s *ConsoleSource) publish(entries []core.LogEntry) bool {
	if len(entries) == 0 {
		return true
	}
	for i, q := range s.subscribers {
		if q.Put(s.done, entries...) {
			continue
		}
		if i == 0 {
			return false
		}
		s.droppedEntries.Add(uint64(len(entries)))
	}
	s.totalEntries.Add(uint64(len(entries)))
	s.lastEntryTime.Store(entries[len(entries)-1].Time)
	return true
}
