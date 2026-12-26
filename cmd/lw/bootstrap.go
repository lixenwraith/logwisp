package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	_ "github.com/lixenwraith/logwisp/internal/source/console"
	_ "github.com/lixenwraith/logwisp/internal/source/file"
	_ "github.com/lixenwraith/logwisp/internal/source/httpchain"
	_ "github.com/lixenwraith/logwisp/internal/source/null"
	_ "github.com/lixenwraith/logwisp/internal/source/random"
	_ "github.com/lixenwraith/logwisp/internal/source/tcpchain"

	_ "github.com/lixenwraith/logwisp/internal/sink/console"
	_ "github.com/lixenwraith/logwisp/internal/sink/file"
	_ "github.com/lixenwraith/logwisp/internal/sink/http"
	_ "github.com/lixenwraith/logwisp/internal/sink/httpchain"
	_ "github.com/lixenwraith/logwisp/internal/sink/null"
	_ "github.com/lixenwraith/logwisp/internal/sink/tcp"
	_ "github.com/lixenwraith/logwisp/internal/sink/tcpchain"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/service"
	"github.com/lixenwraith/logwisp/internal/version"

	"github.com/lixenwraith/log"
	"github.com/lixenwraith/log/sanitizer"
	"github.com/lixenwraith/toml"
)

// bootstrapInitial handles initial service startup with status reporter
func bootstrapInitial(ctx context.Context, cfg *config.Config) (*service.Service, context.CancelFunc, error) {
	svc, err := bootstrapService(ctx, cfg, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to bootstrap service: %w", err)
	}
	authz.EndStartup() // a reload reads no descriptor, pipe or terminal

	if err := svc.Start(); err != nil {
		svc.Shutdown()
		return nil, nil, fmt.Errorf("failed to start service pipelines: %w", err)
	}

	var statusCancel context.CancelFunc
	if cfg.StatusReporter {
		statusCancel = startStatusReporter(ctx, svc)
	}

	return svc, statusCancel, nil
}

// A reload whose new service failed to start after the old one stopped runs
// oldCfg again, rebuilt (errRestored); when that fails too, nothing runs until
// a later reload succeeds (errServiceStopped)
var (
	errRestored       = errors.New("new service failed to start; the previous configuration runs again")
	errServiceStopped = errors.New("old service stopped, new one failed to start")
)

// handleReload replaces oldSvc, which runs oldCfg, by newCfg's service, with
// the status reporter; tap is the screen's, nil for none
func handleReload(ctx context.Context, newCfg, oldCfg *config.Config, oldSvc *service.Service, statusCancel context.CancelFunc, tap *core.Tap) (*service.Service, *config.Config, context.CancelFunc, error) {
	logger.Info("msg", "Starting configuration hot reload")

	if err := config.ValidateConfig(newCfg); err != nil {
		logger.Error("msg", "Invalid reload configuration, keeping old service running", "error", oneLine(err))
		return nil, nil, nil, err
	}

	// Bootstrap a new service to ensure it's valid before touching the old one
	logger.Debug("msg", "Bootstrapping new service with updated config")
	newService, err := bootstrapService(ctx, newCfg, tap)
	if err != nil {
		logger.Error("msg", "Failed to bootstrap new service, keeping old service running", "error", err)
		return nil, nil, nil, err
	}

	if statusCancel != nil {
		statusCancel()
	}
	if oldSvc != nil {
		logger.Info("msg", "Shutting down old service before activating new one")
		oldSvc.Shutdown()
	}

	// The new service takes over the old one's sockets; those it does not
	// listen on, as it dropped or moved their addresses, close after
	defer core.ReleaseIdle()
	if err := newService.Start(); err != nil {
		newService.Shutdown()
		if svc, cancel := restart(ctx, oldCfg, tap); svc != nil {
			logger.Error("msg", "Failed to start new service pipelines after reload, previous configuration restored", "error", err)
			return svc, oldCfg, cancel, fmt.Errorf("%w: %w", errRestored, err)
		}
		logger.Error("msg", "Failed to start new service pipelines after reload. The application may be in a non-functional state.", "error", err)
		return nil, nil, nil, fmt.Errorf("%w: %w", errServiceStopped, err)
	}

	var newStatusCancel context.CancelFunc
	if newCfg.StatusReporter {
		newStatusCancel = startStatusReporter(ctx, newService)
	}

	logger.Info("msg", "Configuration hot reload completed successfully")
	return newService, newCfg, newStatusCancel, nil
}

// restart builds and starts cfg's service again, with its status reporter,
// on the sockets core.Listen still holds; nil when there is no cfg, or it no
// longer builds or starts
func restart(ctx context.Context, cfg *config.Config, tap *core.Tap) (*service.Service, context.CancelFunc) {
	if cfg == nil {
		return nil, nil
	}
	svc, err := bootstrapService(ctx, cfg, tap)
	if err != nil {
		return nil, nil
	}
	if err := svc.Start(); err != nil {
		svc.Shutdown()
		return nil, nil
	}
	var cancel context.CancelFunc
	if cfg.StatusReporter {
		cancel = startStatusReporter(ctx, svc)
	}
	return svc, cancel
}

// bootstrapService builds the service and its pipelines, which offer what
// their flows decide to tap from their first entry; nil for none
func bootstrapService(ctx context.Context, cfg *config.Config, tap *core.Tap) (*service.Service, error) {
	svc, err := service.NewService(ctx, cfg, logger)
	if err != nil {
		logger.Error("msg", "Failed to initialize service",
			"component", "bootstrap",
		)
		return nil, err
	}
	svc.SetTap(tap)

	logger.Info("msg", "LogWisp started",
		"version", version.Short(),
	)

	return svc, nil
}

// checkConfig builds every pipeline and plugin as a start would, so TLS files,
// credentials and options are loaded and their warnings print, then exits
// before anything binds or reads: plugins start goroutines only in Start. The
// files missing are told apart from what is wrong, every one, and fail the check
// unless allowed; of the plugins they are missing for the options alone are
// checked, as the load did.
func checkConfig(cfg *config.Config, allowMissing bool) int {
	if _, err := logConfig(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "configuration invalid: logging: %v\n", err)
		return 1
	}
	cfg.Logging.Output, cfg.Logging.Level = "stderr", "warn"
	if err := initializeLogger(cfg); err == nil && logger.Start() == nil {
		defer shutdownLogger()
	}
	missing := setAsideMissing(cfg)
	for _, file := range missing {
		fmt.Fprintf(os.Stderr, "file missing: %s\n", file)
	}
	if _, err := service.NewService(context.Background(), cfg, logger); err != nil {
		fmt.Fprintf(os.Stderr, "configuration invalid: %v\n", err)
		return 1
	}
	ok := fmt.Sprintf("configuration ok: %d pipeline(s)", len(cfg.Pipelines))
	switch n := len(missing); {
	case n == 0:
	case !allowMissing:
		fmt.Fprintf(os.Stderr, "%s, but for %d file(s) missing (--allow-missing passes them)\n", ok, n)
		return 1
	default:
		ok += fmt.Sprintf(", %d file(s) missing", n)
	}
	fmt.Println(ok)
	return 0
}

// setAsideMissing puts the null plugin in the place of each source and sink that
// a file is missing for, so that the others are built, and names the files
func setAsideMissing(cfg *config.Config) (files []string) {
	lacks := func(path, role, id, typ string, options map[string]any) bool {
		missing := config.Missing(role, typ, options)
		for _, file := range missing {
			files = append(files, fmt.Sprintf("%s.plugin_%ss[%s].config.%s", path, role, id, file))
		}
		return len(missing) > 0
	}
	for i := range cfg.Pipelines {
		p, path := &cfg.Pipelines[i], fmt.Sprintf("pipelines[%d]", i)
		for k, s := range p.PluginSources {
			if lacks(path, "source", s.ID, s.Type, s.Config) {
				p.PluginSources[k] = config.PluginSourceConfig{ID: s.ID, Type: "null"}
			}
		}
		for k, s := range p.PluginSinks {
			if lacks(path, "sink", s.ID, s.Type, s.Config) {
				p.PluginSinks[k] = config.PluginSinkConfig{ID: s.ID, Type: "null"}
			}
		}
	}
	return files
}

// dumpConfig prints the effective configuration, flags and environment
// resolved into it, as a file lw -c reads back.
func dumpConfig(cfg *config.Config, w io.Writer) int {
	config.Uninherit(cfg.Pipelines, cfg.Color)
	data, err := toml.Marshal(cfg)
	if err == nil {
		_, err = w.Write(data)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func initializeLogger(cfg *config.Config) error {
	logger = log.NewLogger()
	logCfg, err := logConfig(cfg)
	if err != nil {
		return err
	}
	// In every output mode: without a handler the writer prints each of its
	// failures on standard error itself
	logger.SetErrorHandler(reportLogFailure)
	if logCfg.EnableFile {
		if err := config.LogDir(logCfg.Directory, logCfg.Name+"."+logCfg.Extension); err != nil {
			return fmt.Errorf("log file: %w", err)
		}
	}
	return logger.ApplyConfig(logCfg)
}

// reportLogFailure prints what the writer of lw's own log fails at, a
// rotation, a full disk or a closed console, which that log cannot say: on
// standard error, the first a minute, as a failing write repeats for every
// record
func reportLogFailure(msg string) {
	now := time.Now().UnixNano()
	if next := logFailureAt.Load(); now >= next && logFailureAt.CompareAndSwap(next, now+int64(time.Minute)) {
		fmt.Fprintf(os.Stderr, "lw: its own log: %s\n", msg)
	}
}

var logFailureAt atomic.Int64

// logConfig is the settings of lw's own log as its writer takes them, checked
// without making a directory or a file, so that --check reports them too
func logConfig(cfg *config.Config) (*log.Config, error) {
	logCfg := log.DefaultConfig()

	if cfg.Quiet || cfg.Logging.Output == "none" {
		logCfg.Level = 255 // A level that disables all output, so no record is built
		logCfg.EnableFile = false
		logCfg.EnableConsole = false
		return logCfg, nil
	}

	levelValue, err := log.Level(cfg.Logging.Level)
	if err != nil {
		return nil, fmt.Errorf("invalid log level: %w", err)
	}
	logCfg.Level = levelValue

	logCfg.Format = cmp.Or(cfg.Logging.Format, "txt")
	// Peers write into this log (addresses, names, errors): no control rune
	// of theirs reaches a terminal showing it unless raw is asked for
	logCfg.Sanitization = sanitizer.PolicyJSON
	if cfg.Logging.Sanitization != "" {
		logCfg.Sanitization = sanitizer.PolicyPreset(cfg.Logging.Sanitization)
	}

	switch cfg.Logging.Output {
	case "stdout":
		logCfg.EnableFile = false
		logCfg.EnableConsole = true
		logCfg.ConsoleTarget = "stdout"
	case "stderr":
		logCfg.EnableFile = false
		logCfg.EnableConsole = true
		logCfg.ConsoleTarget = "stderr"
	case "split":
		logCfg.EnableFile = false
		logCfg.EnableConsole = true
		logCfg.ConsoleTarget = "split"
	case "file":
		logCfg.EnableFile = true
		logCfg.EnableConsole = false
		configureFileLogging(logCfg, cfg)
	case "all":
		logCfg.EnableFile = true
		logCfg.EnableConsole = true
		logCfg.ConsoleTarget = "split"
		configureFileLogging(logCfg, cfg)
	default:
		return nil, fmt.Errorf("invalid log output mode: %s", cfg.Logging.Output)
	}
	if err := logCfg.Validate(); err != nil {
		// The writer returns every setting it refuses, a line each
		return nil, errors.New(oneLine(err))
	}
	if !logCfg.EnableFile {
		return logCfg, nil
	}
	if err := config.CheckLogDir(logCfg.Directory, logCfg.Name+"."+logCfg.Extension); err != nil {
		return nil, fmt.Errorf("log file: %w", err)
	}
	return logCfg, nil
}

func configureFileLogging(logCfg *log.Config, cfg *config.Config) {
	// lw's log is sparse, startup and warnings: one fsync a second at most,
	// not ten, bounds what a crash loses without costing a busy disk
	logCfg.FlushIntervalMs = 1000
	// The limits delete lw's files alone, the writer's default, so the
	// directory can be shared, with a file sink among others; files and links
	// as the file sink's
	logCfg.FileMode, logCfg.FollowSymlinks = 0o640, false
	if cfg.Logging.File != nil {
		logCfg.Directory = config.ExpandHome(cfg.Logging.File.Directory)
		logCfg.Name = cfg.Logging.File.Name
		logCfg.MaxSizeKB = cfg.Logging.File.MaxSizeMB * 1000
		logCfg.MaxTotalSizeKB = cfg.Logging.File.MaxTotalSizeMB * 1000
		if cfg.Logging.File.RetentionHours > 0 {
			logCfg.RetentionPeriodHrs = cfg.Logging.File.RetentionHours
		}
	}
}
