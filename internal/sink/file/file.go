package file

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"

	"github.com/lixenwraith/log"
)

const (
	// confirmBytes is the most written at once of entries whose source asks
	// after them, each write waited for; the writer's own batches are as large
	confirmBytes = 32 << 10

	// retryInterval is between tries of a write that failed: a full disk is
	// looked at again each time
	retryInterval = 250 * time.Millisecond
)

func init() {
	if err := plugin.RegisterSink("file", NewFileSinkPlugin); err != nil {
		panic(fmt.Sprintf("failed to register file sink: %v", err))
	}
}

// FileSink writes log entries to files with rotation
type FileSink struct {
	// Plugin identity and session management
	id      string
	proxy   *session.Proxy
	session *session.Session

	// Configuration
	config *config.FileSinkOptions

	// Application
	input        *core.Queue[core.TransportEvent]
	writer       *log.Logger // internal logger for file writing
	writerConfig *log.Config
	logger       *log.Logger // application logger
	batch        []byte      // the payloads of one record, reused
	waits        bool        // on_full = "wait": every entry is in the file before the next
	refused      time.Time   // when the disk last refused a write; the loop's, as the next two
	since        time.Time   // when it began to, zero while it writes
	letGo        bool        // it refused for wait_timeout_ms: the pipeline goes on, the queue drops

	// Runtime
	done      chan struct{}
	exited    chan struct{}
	started   atomic.Bool
	startTime time.Time

	// Statistics
	totalProcessed atomic.Uint64
	lastProcessed  core.AtomicTime
	diagnosedAt    atomic.Int64 // when the writer's next report is logged, in Unix nanoseconds
}

func NewFileSinkPlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (sink.Sink, error) {
	opts, err := config.Decode[config.FileSinkOptions]("sink", "file", configMap)
	if err != nil {
		return nil, err
	}

	writerConfig := log.DefaultConfig()
	writerConfig.Directory = opts.Directory
	writerConfig.Name = opts.Name
	writerConfig.MaxSizeKB = opts.MaxSizeMB * 1000
	writerConfig.MaxTotalSizeKB = opts.MaxTotalSizeMB * 1000
	writerConfig.MinDiskFreeKB = opts.MinDiskFreeMB * 1000
	writerConfig.RetentionPeriodHrs = opts.RetentionHours
	// The limits delete this sink's files alone, the writer's default. Its
	// group may read the files, as under the services' umask; a link at the
	// path is refused at the open too, not only by CheckLogDir before it
	writerConfig.FileMode, writerConfig.FollowSymlinks = 0o640, false
	writerConfig.BufferSize = opts.BufferSize
	writerConfig.FlushIntervalMs = opts.FlushIntervalMs
	// The payload is already formatted: the writer adds nothing and writes the file only
	writerConfig.EnableConsole = false
	writerConfig.EnableFile = true
	writerConfig.ShowTimestamp = false
	writerConfig.ShowLevel = false
	writerConfig.Format = "raw"

	// Validated here, applied in Start: applying creates the directory and
	// file, which lw --check and a rejected reload must not do. Every setting
	// the writer refuses reads on this sink's one line, "; " between them
	if err := writerConfig.Validate(); err != nil {
		return nil, fmt.Errorf("failed to initialize file writer: %s", strings.ReplaceAll(err.Error(), "\n", "; "))
	}
	if err := config.CheckLogDir(writerConfig.Directory, writerConfig.Name+"."+writerConfig.Extension); err != nil {
		return nil, fmt.Errorf("file sink: %w", err)
	}

	fs := &FileSink{
		id:           id,
		proxy:        proxy,
		config:       opts,
		input:        core.NewQueue[core.TransportEvent](int(opts.BufferSize)),
		writer:       log.NewLogger(),
		writerConfig: writerConfig,
		waits:        opts.OnFull == "wait",
		done:         make(chan struct{}),
		exited:       make(chan struct{}),
		logger:       logger,
	}
	fs.writer.SetErrorHandler(fs.diagnose)

	fs.session = proxy.CreateSession(
		fmt.Sprintf("file:///%s/%s", opts.Directory, opts.Name),
		map[string]any{
			"instance_id": id,
			"type":        "file",
			"directory":   opts.Directory,
			"name":        opts.Name,
		},
	)

	fs.logger.Info("msg", "File sink initialized",
		"component", "file_sink",
		"instance_id", id,
		"directory", opts.Directory,
		"name", opts.Name)

	return fs, nil
}

func (fs *FileSink) Capabilities() []core.Capability {
	caps := []core.Capability{
		core.CapSessionAware, // Single output session
		core.CapConfirm,      // an entry is delivered once the file has it
	}
	if fs.waits {
		caps = append(caps, core.CapBackpressure)
	}
	return caps
}

func (fs *FileSink) Input() *core.Queue[core.TransportEvent] {
	return fs.input
}

func (fs *FileSink) Start(ctx context.Context) error {
	c := fs.writerConfig
	if err := config.LogDir(c.Directory, c.Name+"."+c.Extension); err != nil {
		return fmt.Errorf("file sink: %w", err)
	}
	if err := fs.writer.ApplyConfig(c); err != nil {
		return fmt.Errorf("failed to initialize file writer: %w", err)
	}
	if err := fs.writer.Start(); err != nil {
		return fmt.Errorf("failed to start file writer: %w", err)
	}

	fs.startTime = time.Now()
	fs.started.Store(true)
	go func() {
		defer close(fs.exited)
		sink.Loop(ctx, fs.done, fs.input, fs.write)
	}()

	fs.logger.Info("msg", "File sink started",
		"component", "file_sink",
	)
	fs.logger.Debug("msg", "File sink config",
		"component", "file_sink",
		"directory", fs.config.Directory,
		"name", fs.config.Name,
		"max_size_mb", fs.config.MaxSizeMB,
		"max_total_size_mb", fs.config.MaxTotalSizeMB,
		"min_disk_free_mb", fs.config.MinDiskFreeMB,
		"retention_hours", fs.config.RetentionHours,
		"buffer_size", fs.config.BufferSize,
		"flush_interval_ms", fs.config.FlushIntervalMs,
	)

	return nil
}

func (fs *FileSink) Stop() {
	fs.logger.Info("msg", "Stopping file sink",
		"component", "file_sink",
		"directory", fs.config.Directory,
		"name", fs.config.Name)

	// The loop writes what is queued before the writer shuts down. A disk that
	// does not answer holds it no longer than it does a network sink.
	close(fs.done)
	if fs.started.Load() {
		select {
		case <-fs.exited:
		case <-time.After(core.SinkFlushTimeout):
			fs.logger.Warn("msg", "File sink's disk does not answer: stopped without the queued entries",
				"component", "file_sink",
				"instance_id", fs.id,
				"queued", fs.input.Len())
		}
	}

	if fs.session != nil {
		fs.proxy.RemoveSession(fs.session.ID)
	}

	if err := fs.writer.Shutdown(core.LoggerShutdownTimeout); err != nil {
		fs.logger.Error("msg", "Error shutting down file writer",
			"component", "file_sink",
			"error", err)
	}

	fs.logger.Info("msg", "File sink stopped",
		"component", "file_sink",
		"instance_id", fs.id,
		"total_processed", fs.totalProcessed.Load(),
		"dropped_records", fs.writer.Dropped())
}

// diagnose logs what the writer reports of itself, a rotation that failed or
// a full disk, which only dropped_records would otherwise show. A failing
// write repeats for every record, so the first report a minute is logged.
func (fs *FileSink) diagnose(msg string) {
	now := time.Now().UnixNano()
	if next := fs.diagnosedAt.Load(); now >= next && fs.diagnosedAt.CompareAndSwap(next, now+int64(time.Minute)) {
		fs.logger.Warn("msg", "File sink's writer failed; more within a minute are not logged",
			"component", "file_sink",
			"instance_id", fs.id,
			"error", msg)
	}
}

func (fs *FileSink) GetStats() sink.SinkStats {
	return sink.SinkStats{
		ID:             fs.id,
		Type:           "file",
		TotalProcessed: fs.totalProcessed.Load(),
		StartTime:      fs.startTime,
		LastProcessed:  fs.lastProcessed.Load(),
		Details: map[string]any{
			"directory":       fs.config.Directory,
			"name":            fs.config.Name,
			"dropped_records": fs.writer.Dropped(),
		},
	}
}

// write writes the events in their order: those whose source asks after them,
// or all where the sink waits, are in the file before it goes on, the others
// are the writer's to write. False once Stop ends the tries of a write that
// fails: what is left is then lost.
func (fs *FileSink) write(events []core.TransportEvent) bool {
	for len(events) > 0 {
		held, n := fs.holds(events[0]), 1
		for n < len(events) && fs.holds(events[n]) == held {
			n++
		}
		if !held {
			fs.hand(events[:n])
		} else if left := fs.deliver(events[:n]); len(left) > 0 {
			left = append(left, events[n:]...)
			core.Settle(left, false)
			fs.logger.Warn("msg", "File sink stopped while its disk refused the entries held",
				"component", "file_sink",
				"instance_id", fs.id,
				"entries", len(left))
			return false
		}
		events = events[n:]
	}
	return true
}

// holds reports whether the event is written before the sink goes on
func (fs *FileSink) holds(event core.TransportEvent) bool {
	return fs.waits || event.Entry.Receipt != nil
}

// deliver writes the events, a batch at a time, and settles each batch once the
// file has it. A batch the disk refuses is tried again until it takes it, but
// for its entries whose peer waits: that one is told, and sends them again,
// as it is while a refusal is fresh. It returns the events left at Stop.
func (fs *FileSink) deliver(events []core.TransportEvent) []core.TransportEvent {
	if cap(fs.batch) > 4*confirmBytes {
		fs.batch = nil // a long entry's is not held
	}
	for len(events) > 0 {
		if r := events[0].Entry.Receipt; r.Lost() {
			r.Settle(1, false)
			events = events[1:]
			continue
		}
		n := 1
		fs.batch = append(fs.batch[:0], events[0].Payload...)
		for n < len(events) && len(fs.batch)+len(events[n].Payload) <= confirmBytes && !events[n].Entry.Receipt.Lost() {
			fs.batch = append(fs.batch, events[n].Payload...)
			n++
		}
		// A disk that refused is looked at again each retryInterval, not each batch
		fresh := time.Since(fs.refused) < retryInterval
		if !fresh {
			err := fs.writer.WriteLines(fs.batch)
			if err == nil {
				fs.totalProcessed.Add(uint64(n))
				fs.lastProcessed.Store(time.Now())
				core.Settle(events[:n], true)
				events = events[n:]
				fs.written()
				continue
			}
			if fs.refused = time.Now(); fs.since.IsZero() {
				fs.since = fs.refused
			}
			fs.diagnose(err.Error())
		}
		fs.unwritten()
		held := events[:0]
		for _, event := range events[:n] {
			if r := event.Entry.Receipt; r.Urgent() {
				r.Settle(1, false)
			} else {
				held = append(held, event)
			}
		}
		if events = append(held, events[n:]...); len(held) == 0 {
			continue
		}
		select {
		case <-time.After(retryInterval):
		case <-fs.done:
			return events
		}
	}
	return nil
}

// unwritten lets the pipeline go on, where the sink holds it, once the disk
// refused for wait_timeout_ms: the queue then drops as any other, so a disk
// costs the pipeline that long and no longer
func (fs *FileSink) unwritten() {
	limit := time.Duration(fs.config.WaitTimeoutMS) * time.Millisecond
	if !fs.waits || fs.letGo || limit == 0 || fs.since.IsZero() || time.Since(fs.since) < limit {
		return
	}
	fs.letGo = true
	fs.input.Hold(false)
	fs.logger.Warn("msg", "File sink writes nothing: its pipeline goes on without it, and its full queue drops",
		"component", "file_sink",
		"instance_id", fs.id,
		"waited", limit)
}

// written has the pipeline wait again for a sink that let it go
func (fs *FileSink) written() {
	if fs.since = (time.Time{}); fs.letGo {
		fs.letGo = false
		fs.input.Hold(true)
		fs.logger.Info("msg", "File sink writes again: its pipeline waits for it",
			"component", "file_sink",
			"instance_id", fs.id)
	}
}

// hand hands the writer the events' payloads, a batch a record, so a burst
// takes one write and one slot of the writer's queue. The writer keeps what
// it is handed until it writes it: an event's own payload when it comes
// alone, else a copy of the batch, no larger than what it holds.
func (fs *FileSink) hand(events []core.TransportEvent) {
	if len(events) == 1 {
		fs.writer.Write(events[0].Payload)
		fs.totalProcessed.Add(1)
		fs.lastProcessed.Store(time.Now())
		return
	}
	fs.batch, _ = sink.Batches(fs.batch, events, payload, func(batch []byte, n int) bool {
		fs.writer.Write(bytes.Clone(batch))
		fs.totalProcessed.Add(uint64(n))
		return true
	})
	fs.lastProcessed.Store(time.Now())
}

func payload(dst []byte, event core.TransportEvent) []byte { return append(dst, event.Payload...) }
