package file

import (
	"bytes"
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"

	"github.com/lixenwraith/log"
)

// init registers the component in plugin factory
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
	input        chan core.TransportEvent
	writer       *log.Logger // internal logger for file writing
	writerConfig *log.Config
	logger       *log.Logger // application logger
	batch        []byte      // the payloads of one record, reused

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

// NewFileSinkPlugin creates a file sink through plugin factory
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
	writerConfig.CleanupOwnFiles = true // the limits delete this sink's files alone
	// Its group may read the files, as under the services' umask; a link at
	// the path is refused at the open too, not only by CheckLogDir before it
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
	// file, which lw --check and a rejected reload must not do
	if err := writerConfig.Validate(); err != nil {
		return nil, fmt.Errorf("failed to initialize file writer: %w", err)
	}
	if err := config.CheckLogDir(writerConfig.Directory, writerConfig.Name+"."+writerConfig.Extension); err != nil {
		return nil, fmt.Errorf("file sink: %w", err)
	}

	fs := &FileSink{
		id:           id,
		proxy:        proxy,
		config:       opts,
		input:        make(chan core.TransportEvent, opts.BufferSize),
		writer:       log.NewLogger(),
		writerConfig: writerConfig,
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

// Capabilities returns supported capabilities
func (fs *FileSink) Capabilities() []core.Capability {
	return []core.Capability{
		core.CapSessionAware, // Single output session
	}
}

// Input returns the channel for sending transport events
func (fs *FileSink) Input() chan<- core.TransportEvent {
	return fs.input
}

// Start begins the processing loop for the sink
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
	go fs.processLoop(ctx)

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

// Stop gracefully shuts down the sink
func (fs *FileSink) Stop() {
	fs.logger.Info("msg", "Stopping file sink",
		"component", "file_sink",
		"directory", fs.config.Directory,
		"name", fs.config.Name)

	// The loop writes what is queued before the writer shuts down
	close(fs.done)
	if fs.started.Load() {
		<-fs.exited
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

// GetStats returns the sink's statistics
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

// processLoop writes transport events until stopped, then what is queued
func (fs *FileSink) processLoop(ctx context.Context) {
	defer close(fs.exited)
	for {
		select {
		case event := <-fs.input:
			fs.write(event)
		case <-ctx.Done():
			fs.drain()
			return
		case <-fs.done:
			fs.drain()
			return
		}
	}
}

func (fs *FileSink) drain() {
	for {
		select {
		case event := <-fs.input:
			fs.write(event)
		default:
			return
		}
	}
}

// write hands the writer the payload with those queued behind it, a batch a
// record, so a burst takes one write and one slot of the writer's queue. The
// writer keeps what it is handed until it writes it, so it is handed a copy
// of the batch, no larger than what it holds.
func (fs *FileSink) write(event core.TransportEvent) {
	for more := true; more; {
		batch, n := event.Payload, 1
		more = false
		if len(fs.input) > 0 && len(batch) < core.SinkWriteBatchBytes {
			fs.batch, n, event, more = sink.Batch(fs.batch, event, fs.input, payload)
			batch = bytes.Clone(fs.batch)
		}
		fs.writer.Write(batch)
		fs.totalProcessed.Add(uint64(n))
		fs.lastProcessed.Store(time.Now())
	}
	fs.batch = sink.Kept(fs.batch)
}

func payload(dst []byte, event core.TransportEvent) []byte { return append(dst, event.Payload...) }
