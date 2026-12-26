package file

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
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
	readers     readers // the files by what they are, each read by one watcher
	logger      *log.Logger

	// The places on disk, with position_file set: nil keeps them in memory. A
	// name's trail outlives its watcher, until all of it is delivered.
	places *places
	trails map[string]*trail // by path, as watchers
	found  []kept            // the places of the run before, until the first scan
	begun  bool              // files found from now on are new: read from their start
	saves  sync.Mutex        // one save at a time, of the scans' and the poll's
	saving string            // the last save's error, "" for none; under saves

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
		trails:     make(map[string]*trail),
		ownSkipped: make(map[string]bool),
		logger:     logger,
	}
	if opts.PositionFile != "" {
		if dir, name := filepath.Split(opts.PositionFile); name == "" {
			return nil, fmt.Errorf("position_file %s names no file", opts.PositionFile)
		} else if err := config.CheckLogDir(filepath.Clean(dir), name); err != nil {
			return nil, fmt.Errorf("position_file: %w", err)
		}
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
		"from", opts.From,
		"position_file", opts.PositionFile)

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
	if err := fs.openPlaces(); err != nil {
		return err
	}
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

// openPlaces reads the places the run before kept, where they are kept: not at
// construction, as the service that keeps them may run until this one starts
func (fs *FileSource) openPlaces() (err error) {
	if fs.config.PositionFile == "" {
		return nil
	}
	fs.places, fs.found, fs.begun, err = openPlaces(fs.config.PositionFile, started{fs.config.Directory, fs.config.Pattern})
	if err != nil {
		return fmt.Errorf("position_file: %w", err)
	}
	// Followed as well, it would grow by a line for each it had read
	if info, err := fs.places.file.Stat(); err == nil {
		fs.own = append(fs.own, info)
	}
	return nil
}

// Keep saves the places once the sinks have stopped, and closes their file for
// the source that starts next
func (fs *FileSource) Keep() {
	if fs.places == nil {
		return
	}
	fs.save()
	fs.noteSave(errors.Join(fs.places.file.Sync(), fs.places.file.Close()))
}

// save writes the places that moved, and drops those of names gone and all read.
// What fails is left to the next save.
func (fs *FileSource) save() {
	if fs.places == nil {
		return
	}
	fs.saves.Lock()
	defer fs.saves.Unlock()
	fs.mu.RLock()
	trails := maps.Clone(fs.trails)
	gone := map[string]bool{}
	for path := range trails {
		if fs.watchers[path] == nil {
			gone[path] = true
		}
	}
	fs.mu.RUnlock()

	now := make(map[*trail]place, len(trails))
	for path, t := range trails {
		if at, all := t.now(); !gone[path] || !all {
			now[t] = at
		}
	}
	fs.noteSave(fs.write(trails, now))
}

// write brings the places on disk to those of the trails now, with no lock held
// that a slow disk would hold too. A loose file's is there before the trail it
// is from moves on, and until its new name's is: a kill between two writes
// leaves one of them.
func (fs *FileSource) write(trails map[string]*trail, now map[*trail]place) error {
	for f, at := range fs.readers.adrift(now) {
		if err := fs.places.keep(&f.disk, at); err != nil {
			return err
		}
	}
	for path, t := range trails {
		if at, on := now[t]; on {
			if err := fs.places.keep(&t.disk, at); err != nil {
				return err
			}
			continue
		}
		if err := fs.places.drop(&t.disk); err != nil {
			return err
		}
		fs.mu.Lock()
		if fs.watchers[path] == nil && fs.trails[path] == t {
			delete(fs.trails, path)
		}
		fs.mu.Unlock()
	}
	for _, f := range fs.readers.settled() {
		if err := fs.places.drop(&f.disk); err != nil {
			return err
		}
	}
	return fs.places.begin()
}

// noteSave logs a save's failure as it starts or changes. The places stay those
// of the last good one, so a start would send again what came since.
func (fs *FileSource) noteSave(err error) {
	if changed(&fs.saving, err) && err != nil {
		fs.logger.Warn("msg", "Cannot keep the places read to", "component", "file_source", "instance_id", fs.id, "position_file", fs.config.PositionFile, "error", err)
	}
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
		fs.save()
	}
}

// checkTargets finds matching files and ensures watchers are running for them.
func (fs *FileSource) checkTargets() {
	files, err := fs.scanFile()
	fs.noteScan(err)
	if err != nil {
		return
	}

	created := fs.resume()
	waiting := 0
	for _, file := range files {
		w, room := fs.ensureWatcher(file)
		if w != nil {
			created = append(created, w)
		}
		if !room {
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
	if fs.places != nil && !fs.begun {
		// Where the first files are read from is on disk before a line of them
		// is sent, and then that the source has begun: what it finds later is new
		fs.saves.Lock()
		fs.places.mark = &started{fs.config.Directory, fs.config.Pattern}
		fs.saves.Unlock()
		fs.save()
	}
	fs.begun = true
	for _, w := range created {
		fs.run(w)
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

// resume makes the watchers that go on from the places the run before kept: in
// the file each is in, whatever its name by now
func (fs *FileSource) resume() []*fileWatcher {
	if fs.found == nil {
		return nil
	}
	files := listed(fs.dir.Load(), "")
	for _, k := range fs.found {
		fs.readers.restore(k, fs.match.MatchString(holding(files, k.place)))
	}
	// The shorter name first: where a rotation gave its file another name that is
	// followed too, it reads on in it, and then what came after
	slices.SortStableFunc(fs.found, func(a, b kept) int { return cmp.Compare(len(a.Name), len(b.Name)) })
	var created []*fileWatcher
	for _, k := range fs.found {
		if k.Name == "" {
			continue
		}
		path := filepath.Join(fs.config.Directory, k.Name)
		t := &trail{at: k.place, run: new(core.Run), disk: k}
		if !fs.match.MatchString(k.Name) { // the pattern is another now
			fs.mu.Lock()
			fs.trails[path] = t // without a watcher: the next save drops the place
			fs.mu.Unlock()
			continue
		}
		w := fs.newWatcher(path)
		w.trail = t
		for range listings {
			if w.resume(k.place, holding(files, k.place)) {
				break
			}
			files = listed(fs.dir.Load(), "") // a rotation moved the names along
		}
		fs.mu.Lock()
		fs.trails[path], fs.watchers[path] = t, w
		fs.mu.Unlock()
		created = append(created, w)
	}
	fs.found = nil
	return created
}

// holding is the name of the file a place is in, its own if that still is one
func holding(files map[string]os.FileInfo, p place) string {
	if info := files[p.Name]; info != nil && inodeOf(info) == p.Inode {
		return p.Name
	}
	for name, info := range files {
		if inodeOf(info) == p.Inode {
			return name
		}
	}
	return ""
}

// newWatcher makes the watcher of a path: from the file's start, where the
// source keeps its places and has begun, as the file is new to it
func (fs *FileSource) newWatcher(path string) *fileWatcher {
	w := newFileWatcher(&fs.dir, path, fs.config.Raw, fs.config.From == "start" || fs.places != nil && fs.begun, fs.publish, fs.logger)
	w.readers, w.awaited, w.follows = &fs.readers, fs.awaited, fs.match
	return w
}

// ensureWatcher makes a watcher for the given path if there is none, unless it
// is lw's own output, for run to start; false reports only a path left waiting
// past maxFollowed
func (fs *FileSource) ensureWatcher(path string) (created *fileWatcher, room bool) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	if w, exists := fs.watchers[path]; exists {
		w.unlisted.Store(false)
		return nil, true
	}
	if fs.isOwn(path) {
		return nil, true
	}
	if len(fs.watchers) >= maxFollowed {
		return nil, false
	}

	w := fs.newWatcher(path)
	if fs.places != nil {
		if w.trail = fs.trails[path]; w.trail == nil {
			w.trail = &trail{run: new(core.Run)}
			fs.trails[path] = w.trail
		}
	}
	if w.early = !fs.begun; w.early && fs.places != nil {
		w.note(w.initPosition()) // for the places on disk before the first line
	}
	fs.watchers[path] = w

	fs.logger.Debug("msg", "Created file watcher",
		"component", "file_source",
		"path", path)
	return w, true
}

// run has the watcher follow its name until Stop, or until no scan lists it
func (fs *FileSource) run(w *fileWatcher) {
	fs.wg.Add(1)
	go func() {
		defer fs.wg.Done()
		if err := w.watch(fs.ctx); err != nil { // stopped: the name is still followed, for its place
			fs.logger.Debug("msg", "Watcher cancelled",
				"component", "file_source",
				"path", w.directory)
			return
		}
		fs.removeWatcher(w.directory, w)
	}()
}

// awaited looks at a file no watcher has read, under a name that rotations may
// give the files of another watcher's, and says to wait while that one may read
// it: its name holds another file by now than the one read last, so this one may
// have stood there meanwhile, or this one is a copy of its file, as copytruncate
// makes before it empties that. of is the one whose lines the file holds then.
func (fs *FileSource) awaited(w *fileWatcher, file *os.File, info os.FileInfo) (wait bool, of *fileWatcher) {
	type origin struct {
		watcher *fileWatcher
		at      place
	}
	var origins []origin
	fs.mu.RLock()
	for _, o := range fs.watchers {
		if rest, ok := strings.CutPrefix(w.name, o.stem()); !ok || o == w || len(w.name) <= len(o.name) || !strings.ContainsRune("-_.", rune(rest[0])) {
			continue
		}
		o.mu.Lock()
		if o.inode != 0 { // else it has read nothing yet
			origins = append(origins, origin{o, place{Inode: o.inode, Offset: o.position, Tail: o.tail}})
		}
		o.mu.Unlock()
	}
	fs.mu.RUnlock()

	size := info.Size()
	end, err := lastLines(file, size)
	if err != nil || size == 0 && len(origins) > 0 { // a copy begins empty
		return true, nil
	}
	for _, o := range origins {
		now, named, err := w.open(o.watcher.name)
		same := err == nil && inodeOf(named) == o.at.Inode
		copied := same && leads(now, size, named.Size(), end)
		// After that one: a file emptied between the two is seen to be
		replaced := !same || !leads(now, o.at.Offset, named.Size(), o.at.Tail)
		if err == nil {
			now.Close()
		}
		if copied || replaced && o.at.in(file, size) {
			return true, o.watcher
		} else if replaced {
			return true, nil
		}
	}
	return false, nil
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

// cleanupWatchers stops the watchers of files the scan no longer lists, sorted:
// gone, or no longer a file. Each ends once what it holds is read. The listing
// answers without a stat per file under the lock that every entry published
// waits on.
func (fs *FileSource) cleanupWatchers(files []string) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()

	for path, w := range fs.watchers {
		if _, listed := slices.BinarySearch(files, path); !listed && !w.unlisted.Load() {
			w.stop()
			fs.logger.Debug("msg", "Stopping watcher for non-existent file",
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

	receipt := entries[0].Receipt
	receipt.Add(len(entries) * (len(subscribers) - 1))
	for _, q := range subscribers {
		if q.Put(fs.ctx.Done(), entries...) {
			continue
		}
		if receipt == nil {
			fs.droppedEntries.Add(uint64(len(entries)))
		}
		receipt.Settle(len(entries), false) // the next start sends them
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
