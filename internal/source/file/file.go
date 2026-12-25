package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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

// maxFollowed bounds the files one source follows: each is a goroutine, and an
// open and a stat every poll. Past it the other files matching wait.
const maxFollowed = 4096

// scanShare spaces scans by this many times what the last took: a scan reads
// the whole directory, which whoever writes there can fill, so scanning takes
// one part in ten of the source's time at most
const scanShare = 9

// init registers the component in plugin factory
func init() {
	if err := plugin.RegisterSource("file", NewFileSourcePlugin); err != nil {
		panic(fmt.Sprintf("failed to register file source: %v", err))
	}
}

// FileSource monitors log files and tails them
type FileSource struct {
	// Plugin identity and session management
	id      string
	proxy   *session.Proxy
	session *session.Session

	// Configuration
	config *config.FileSourceOptions
	match  *regexp.Regexp // the pattern, compiled once

	// lw's stdout and stderr when they are files: a console sink writes there,
	// so following them would feed lw its own output. ownSkipped is per path
	// already reported, touched only by monitorLoop.
	own        []os.FileInfo
	ownSkipped map[string]bool
	scanErr    string // the last scan's error, "" once it read; monitorLoop's
	capped     bool   // the last scan found more files than maxFollowed; monitorLoop's

	// The directory, held open as the root followed files open in: a link
	// there leads only to a file within it. Opened again when its path names
	// another directory; dirInfo is the one held, monitorLoop's.
	dir     atomic.Pointer[os.Root]
	dirInfo os.FileInfo

	// Application
	subscribers []*core.Queue[core.LogEntry]
	watchers    map[string]*fileWatcher
	logger      *log.Logger

	// Runtime
	mu     sync.RWMutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	totalEntries   atomic.Uint64
	droppedEntries atomic.Uint64 // read, then cut off by Stop while the pipeline was full
	startTime      time.Time
	lastEntryTime  core.AtomicTime
}

// NewFileSourcePlugin creates a file source through plugin factory
func NewFileSourcePlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (source.Source, error) {
	opts, err := config.Decode[config.FileSourceOptions]("source", "file", configMap)
	if err != nil {
		return nil, err
	}

	fs := &FileSource{
		id:         id,
		proxy:      proxy,
		config:     opts,
		match:      regexp.MustCompile(globToRegex(opts.Pattern)),
		watchers:   make(map[string]*fileWatcher),
		ownSkipped: make(map[string]bool),
		logger:     logger,
	}
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
			fs.own = append(fs.own, info)
		}
	}

	fs.session = proxy.CreateSession(
		fmt.Sprintf("file:///%s/%s", opts.Directory, opts.Pattern),
		map[string]any{
			"instance_id": id,
			"type":        "file",
			"directory":   opts.Directory,
			"pattern":     opts.Pattern,
		},
	)

	fs.logger.Info("msg", "File source initialized",
		"component", "file_source",
		"instance_id", id,
		"directory", opts.Directory,
		"pattern", opts.Pattern,
		"raw", opts.Raw,
		"from", opts.From)

	return fs, nil
}

// Capabilities returns supported capabilities
func (fs *FileSource) Capabilities() []core.Capability {
	return []core.Capability{
		core.CapSessionAware, // Tracks sessions per file
		core.CapMultiSession, // Multiple file sessions
	}
}

// Subscribe returns a queue the source publishes its entries to
func (fs *FileSource) Subscribe() *core.Queue[core.LogEntry] {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	q := core.NewQueue[core.LogEntry](1000)
	fs.subscribers = append(fs.subscribers, q)
	return q
}

// Start begins the file monitoring loop
func (fs *FileSource) Start() error {
	fs.ctx, fs.cancel = context.WithCancel(context.Background())
	fs.startTime = time.Now()
	fs.wg.Add(2)
	go fs.monitorLoop()
	go fs.pollLoop()

	fs.logger.Info("msg", "File source started",
		"component", "file_source",
		"path", fs.config.Directory,
		"pattern", fs.config.Pattern,
		"check_interval_ms", fs.config.CheckIntervalMS)
	return nil
}

// Stop gracefully shuts down the file source and all file watchers
func (fs *FileSource) Stop() {
	if fs.cancel != nil {
		fs.cancel()
	}
	fs.wg.Wait()
	if root := fs.dir.Load(); root != nil {
		root.Close()
	}

	fs.proxy.RemoveSession(fs.session.ID)

	fs.mu.Lock()
	for _, w := range fs.watchers {
		w.stop()
	}
	for _, q := range fs.subscribers {
		q.Close()
	}
	fs.mu.Unlock()

	fs.logger.Info("msg", "File source stopped",
		"component", "file_source",
		"instance_id", fs.id,
		"path", fs.config.Directory)
}

// GetStats returns the source's statistics, including active watchers.
func (fs *FileSource) GetStats() source.SourceStats {
	lastEntry := fs.lastEntryTime.Load()

	fs.mu.RLock()
	watcherCount := int64(len(fs.watchers))
	details := make(map[string]any)

	// Add watcher details
	watchers := make([]map[string]any, 0, watcherCount)
	for _, w := range fs.watchers {
		info := w.getInfo()
		watchers = append(watchers, map[string]any{
			"directory":    info.Directory,
			"size":         info.Size,
			"position":     info.Position,
			"entries_read": info.EntriesRead,
			"rotations":    info.Rotations,
			"last_read":    info.LastReadTime,
		})
	}
	details["watchers"] = watchers
	details["active_watchers"] = watcherCount
	fs.mu.RUnlock()

	return source.SourceStats{
		ID:             fs.id,
		Type:           "file",
		TotalEntries:   fs.totalEntries.Load(),
		DroppedEntries: fs.droppedEntries.Load(),
		StartTime:      fs.startTime,
		LastEntryTime:  lastEntry,
		Details:        details,
	}
}

// monitorLoop scans the directory for files to follow each check interval, or
// as scanShare spaces a slow scan
func (fs *FileSource) monitorLoop() {
	defer fs.wg.Done()

	var end time.Time // the last scan's, which took took
	var took time.Duration
	scan := func() {
		start := time.Now()
		fs.checkTargets()
		end = time.Now()
		took = end.Sub(start)
	}
	scan()

	ticker := time.NewTicker(time.Duration(fs.config.CheckIntervalMS) * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-fs.ctx.Done():
			return
		case <-ticker.C:
			if time.Since(end) >= scanShare*took {
				scan()
			}
		}
	}
}

// pollLoop has every watcher look at its file each
// core.FileWatcherPollInterval: one timer for the source, where one a file
// woke a goroutine a file for nothing while the files were quiet
func (fs *FileSource) pollLoop() {
	defer fs.wg.Done()
	ticker := time.NewTicker(core.FileWatcherPollInterval)
	defer ticker.Stop()
	var watchers []*fileWatcher
	for {
		select {
		case <-fs.ctx.Done():
			return
		case <-ticker.C:
		}
		fs.mu.RLock()
		for _, w := range fs.watchers {
			watchers = append(watchers, w)
		}
		fs.mu.RUnlock()
		for _, w := range watchers { // outside the lock: a poke stats the file
			w.poke()
		}
		clear(watchers)
		watchers = watchers[:0]
	}
}

// checkTargets finds matching files and ensures watchers are running for them.
func (fs *FileSource) checkTargets() {
	files, err := fs.scanFile()
	fs.noteScan(err)
	if err != nil {
		return
	}

	waiting := 0
	for _, file := range files {
		if !fs.ensureWatcher(file) {
			waiting++
		}
	}
	if fs.capped != (waiting > 0) {
		if fs.capped = waiting > 0; fs.capped {
			fs.logger.Warn("msg", "File source follows at most 4096 files; the others matching wait",
				"component", "file_source", "instance_id", fs.id, "directory", fs.config.Directory, "waiting", waiting,
				"hint", "narrow pattern, or split the directory between sources")
		}
	}

	fs.cleanupWatchers(files)
}

// noteScan logs when the directory cannot be read and when it can again, not
// every check: a missing one at info, as it may yet be made
func (fs *FileSource) noteScan(err error) {
	switch {
	case !changed(&fs.scanErr, err):
	case err == nil:
		fs.logger.Info("msg", "Directory readable", "component", "file_source", "instance_id", fs.id, "directory", fs.config.Directory)
	case errors.Is(err, os.ErrNotExist):
		fs.logger.Info("msg", "Waiting for directory", "component", "file_source", "instance_id", fs.id, "directory", fs.config.Directory)
	default:
		fs.logger.Warn("msg", "Cannot read directory", "component", "file_source", "instance_id", fs.id, "directory", fs.config.Directory, "error", err)
	}
}

// changed reports whether err differs from the last check's, kept in last
// ("" for none), so a failure is logged as it starts or changes
func changed(last *string, err error) bool {
	text := ""
	if err != nil {
		text = err.Error()
	}
	was := *last
	*last = text
	return text != was
}

// ensureWatcher creates and starts a new file watcher if one doesn't exist for
// the given path, unless it is lw's own output, and reports false only for a
// path left waiting past maxFollowed
func (fs *FileSource) ensureWatcher(path string) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if _, exists := fs.watchers[path]; exists || fs.isOwn(path) {
		return true
	}
	if len(fs.watchers) >= maxFollowed {
		return false
	}

	w := newFileWatcher(&fs.dir, path, fs.config.Raw, fs.config.From == "start", fs.publish, fs.logger)
	w.others = fs.othersOf(w)
	// A rotation renames the file out from under its watcher, so the same inode
	// reappears here under the archive name. Resume where it was left: from the
	// start would re-emit every record the file has already delivered.
	if position, ok := fs.readPosition(path); ok {
		w.position = position
	}
	fs.watchers[path] = w

	fs.logger.Debug("msg", "Created file watcher",
		"component", "file_source",
		"path", path)

	fs.wg.Add(1)
	go func() {
		defer fs.wg.Done()
		if err := w.watch(fs.ctx); err != nil {
			fs.logger.Debug("msg", "Watcher cancelled",
				"component", "file_source",
				"path", path)
		}

		fs.removeWatcher(path, w)
	}()
	return true
}

// readPosition reports how far a running watcher has read the file now at path.
// Callers hold fs.mu.
func (fs *FileSource) readPosition(path string) (int64, bool) {
	file, err := openFollowed(fs.dir.Load(), filepath.Base(path))
	if err != nil {
		return 0, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, false
	}
	return fs.readFile(file, info, nil)
}

// readFile reports how far a running watcher other than but read the file, by
// its inode, if it still holds what that one read last before there: an inode
// can be reused, and more than one watcher can claim it. Callers hold fs.mu.
func (fs *FileSource) readFile(file *os.File, info os.FileInfo, but *fileWatcher) (int64, bool) {
	for _, w := range fs.watchers {
		if w == but {
			continue
		}
		if position, ok := w.resumeAt(file, info); ok {
			return position, true
		}
	}
	return 0, false
}

// othersOf asks the source's other watchers, from w's goroutine, how far they
// read a file: w holds no lock of its own then, so the order is fs.mu, then a
// watcher's mu, as everywhere.
func (fs *FileSource) othersOf(w *fileWatcher) func(*os.File, os.FileInfo) (int64, bool) {
	return func(file *os.File, info os.FileInfo) (int64, bool) {
		fs.mu.RLock()
		defer fs.mu.RUnlock()
		return fs.readFile(file, info, w)
	}
}

// removeWatcher removes only the watcher that finished. A deleted file can be
// recreated before its old watcher observes stop; in that case ensureWatcher
// has already installed a replacement under the same path, which must survive.
func (fs *FileSource) removeWatcher(path string, watcher *fileWatcher) {
	fs.mu.Lock()
	if fs.watchers[path] == watcher {
		delete(fs.watchers, path)
	}
	fs.mu.Unlock()
}

// cleanupWatchers stops and removes the watchers of files the scan no longer
// lists, sorted: gone, or no longer a file. The listing answers without a stat
// per file under the lock that every entry published waits on.
func (fs *FileSource) cleanupWatchers(files []string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	for path, w := range fs.watchers {
		if _, listed := slices.BinarySearch(files, path); !listed {
			w.stop()
			delete(fs.watchers, path)
			fs.logger.Debug("msg", "Cleaned up watcher for non-existent file",
				"component", "file_source",
				"path", path)
		}
	}
}

// publish waits for every subscriber until Stop: a file can be read later, so
// a full pipeline slows the reading instead of losing lines, as on stdin. The
// wait holds no lock, so the scans go on meanwhile.
func (fs *FileSource) publish(entries []core.LogEntry) {
	fs.mu.RLock()
	subscribers := fs.subscribers
	fs.mu.RUnlock()

	fs.totalEntries.Add(uint64(len(entries)))
	fs.lastEntryTime.Store(entries[len(entries)-1].Time)

	for _, q := range subscribers {
		if !q.Put(fs.ctx.Done(), entries...) {
			fs.droppedEntries.Add(uint64(len(entries)))
		}
	}
}

// scanFile finds all files in the configured path that match the pattern,
// sorted, as the directory may list them in any order
func (fs *FileSource) scanFile() ([]string, error) {
	if _, err := fs.openDir(); err != nil {
		return nil, err
	}
	// Listed by its path: the listing of a directory opened in a root stats
	// every entry for its type, which this one's entries carry. The files
	// still open in the root, so only the same directory's names are taken.
	d, err := os.Open(fs.config.Directory)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if info, err := d.Stat(); err != nil {
		return nil, err
	} else if !os.SameFile(info, fs.dirInfo) {
		return nil, errors.New("the directory was replaced as it was listed")
	}

	// Read a part at a time: only the names that match are kept, so a scan
	// holds those, not an entry for every file of the directory
	var files []string
	for {
		entries, err := d.ReadDir(1024)
		for _, entry := range entries {
			// a FIFO, socket or device is no file to follow; a link's target
			// is checked as it opens
			if t := entry.Type(); t != 0 && t != os.ModeSymlink || !fs.match.MatchString(entry.Name()) {
				continue
			}
			files = append(files, filepath.Join(fs.config.Directory, entry.Name()))
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

// openDir returns the directory's root, opening it again when the path names
// another directory: a replaced root is left to its finalizer, as a watcher
// may be opening a file in it.
func (fs *FileSource) openDir() (*os.Root, error) {
	info, err := os.Stat(fs.config.Directory)
	if err != nil {
		return nil, err
	}
	if root := fs.dir.Load(); root != nil && os.SameFile(info, fs.dirInfo) {
		return root, nil
	}
	root, err := os.OpenRoot(fs.config.Directory)
	if err != nil {
		return nil, err
	}
	if fs.dirInfo, err = root.Stat("."); err != nil {
		root.Close()
		return nil, err
	}
	fs.dir.Store(root)
	return root, nil
}

// isOwn reports whether path is lw's own stdout or stderr, warning once per
// path. Callers hold fs.mu.
func (fs *FileSource) isOwn(path string) bool {
	if len(fs.own) == 0 {
		return false
	}
	info, err := fs.dir.Load().Stat(filepath.Base(path))
	if err != nil {
		return false
	}
	for _, own := range fs.own {
		if os.SameFile(info, own) {
			if !fs.ownSkipped[path] {
				fs.ownSkipped[path] = true
				fs.logger.Warn("msg", "Not following lw's own output",
					"component", "file_source",
					"instance_id", fs.id,
					"path", path)
			}
			return true
		}
	}
	return false
}

// globToRegex converts a simple glob pattern to a regular expression.
func globToRegex(glob string) string {
	regex := regexp.QuoteMeta(glob)
	regex = strings.ReplaceAll(regex, `\*`, `.*`)
	regex = strings.ReplaceAll(regex, `\?`, `.`)
	return "^" + regex + "$"
}
