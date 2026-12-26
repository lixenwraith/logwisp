package file

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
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
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

type WatcherInfo struct {
	Directory    string
	Size         int64
	Position     int64
	ModTime      time.Time
	EntriesRead  uint64
	LastReadTime time.Time
	Rotations    int64
}

// The lines read last that are kept, to find the place again in a file an edit
// rewrote, newest first, are tailLines and tailBytes at most; findWithin is how
// much of its end is searched, what a save may append after them
const (
	tailLines  = 8
	tailBytes  = 1 << 10
	findWithin = 64 << 10
)

// settleChecks is how many checks a file whose line read last is missing may go
// on changing, a slow rewrite still being written, before lw decides
const settleChecks = 20

// holeProbe is how much at each end of a rotated file's bytes before the
// position must be NUL to take them for a hole (see pastHole)
const holeProbe = 4 << 10

// readPerCheck bounds what one check reads or skips, so that a watcher sees
// stop between checks however large a file, or a hole in it, grows: a sparse
// file's terabytes cost nothing to make and hours to read
const readPerCheck = 64 << 20

// lingerChecks is how many checks a watcher that keeps its place goes on with a
// file its name left, while the name holds nothing: a minute for a writer that
// was not told yet
const lingerChecks = 600

// errBusy puts a watcher off a file that is another's to read first
var errBusy = errors.New("another watcher reads the file")

// fileWatcher reads the files that stand under a name, one after the other as
// rotations and edits replace them, and hands over their lines
type fileWatcher struct {
	directory    string                   // the file's path, for logs and stats
	dir          *atomic.Pointer[os.Root] // the source's directory, which the file opens in
	name         string                   // the file's name in it
	callback     func([]core.LogEntry)    // takes the entries of a read, core.BatchEntries at most
	raw          bool
	logger       *log.Logger
	readers      *readers       // the source's files, and who reads them
	awaited      awaited        // nil for a watcher alone
	follows      *regexp.Regexp // the names the source follows, nil for a watcher alone
	trail        *trail         // the lines' way to their delivery, nil unless the source keeps its places
	mu           sync.Mutex
	position     int64  // under mu, as the next five
	tail         []byte // the lines before position (lastLines)
	inode        uint64 // the file position is in
	size         int64
	modTime      time.Time
	rotationSeq  int64
	entriesRead  atomic.Uint64
	lastReadTime core.AtomicTime
	wake         chan struct{}               // the source's poll, or stop: time for a check
	quiet        atomic.Pointer[os.FileInfo] // the file as a check left it, read to its end; nil while there is more to do
	unlisted     atomic.Bool                 // the scans find the name no more: it ends once held is read

	// Of the goroutine that watches alone
	placed    bool            // it has a first position
	early     bool            // found by the source's first scan: no watcher has read a file yet
	orphan    bool            // the file of the place kept was not found at the start
	batch     []core.LogEntry // those read and not yet handed over
	held      *os.File        // the file being read, open from the check that judged it
	doubt     *os.File        // the name's file while it changes and lacks the line read last, in place of held
	seen      os.FileInfo     // held, or doubt, as the last check found it
	last      os.FileInfo     // the file let go last
	holds     int             // checks waited for a file to settle, or since the name left held
	idle      int             // of the latter, those since held last grew
	like      *regexp.Regexp  // the names rotations give the name's files, once one is known
	counted   bool            // those names count them, the newest having the lowest number
	copy      uint64          // the inode of a file found to be a copy
	copyOf    *fileWatcher    // of what this one read
	anew      uint64          // the inode of a file found to start anew, once the copy of what it held is read
	tailSize  int64           // the file's size when its last line, unterminated, was last seen to grow
	tailWaits int             // checks since, up to settleChecks
	failed    string          // the last check's error, "" for none
}

// awaited is FileSource.awaited
type awaited func(w *fileWatcher, file *os.File, info os.FileInfo) (wait bool, of *fileWatcher)

// newFileWatcher creates a new watcher for the file at path in dir.
// A start position of 0 reads an existing file whole; -1 seeks to its end.
func newFileWatcher(dir *atomic.Pointer[os.Root], directory string, raw, fromStart bool, callback func([]core.LogEntry), logger *log.Logger) *fileWatcher {
	position := int64(-1)
	if fromStart {
		position = 0
	}
	return &fileWatcher{
		directory: directory,
		dir:       dir,
		name:      filepath.Base(directory),
		callback:  callback,
		raw:       raw,
		readers:   new(readers),
		position:  position,
		logger:    logger,
		wake:      make(chan struct{}, 1),
	}
}

// watch follows the name until ctx ends, or until no scan lists it and what it
// held is read: it finds where to start, again each check until the file opens,
// then reads what is gained. A check runs when the source's poll finds the file
// changed, or not yet quiet.
func (w *fileWatcher) watch(ctx context.Context) error {
	defer func() {
		w.letGo("")
		if w.doubt != nil {
			w.doubt.Close()
		}
	}()

	for {
		check := w.checkFile
		if !w.placed {
			check = w.initPosition
		}
		if err := check(); !errors.Is(err, errBusy) {
			w.note(err)
		}
		if w.unlisted.Load() && w.held == nil && w.doubt == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.wake:
		}
	}
}

// poke has watch run a check, unless the file is as the last one left it,
// read to its end: a quiet file costs the source's poll one stat, and its
// watcher no wake
func (w *fileWatcher) poke() {
	if seen := w.quiet.Load(); seen != nil && !w.unlisted.Load() {
		if info, err := w.dir.Load().Stat(w.name); err == nil && unchanged(info, *seen) {
			return
		}
	}
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// unchanged reports whether info is the file seen, with its size and time
func unchanged(info, seen os.FileInfo) bool {
	return os.SameFile(info, seen) && info.Size() == seen.Size() && info.ModTime().Equal(seen.ModTime())
}

// note logs a check's failure as it starts or changes, not every check; the
// watcher goes on
func (w *fileWatcher) note(err error) {
	if changed(&w.failed, err) && err != nil {
		w.logger.Warn("msg", "Cannot read file", "component", "file_watcher", "path", w.directory, "error", err)
	}
}

// stop ends the watcher once what it holds is read
func (w *fileWatcher) stop() {
	w.unlisted.Store(true)
	w.poke()
}

func (w *fileWatcher) getInfo() WatcherInfo {
	w.mu.Lock()
	info := WatcherInfo{
		Directory:   w.directory,
		Size:        w.size,
		Position:    w.position,
		ModTime:     w.modTime,
		EntriesRead: w.entriesRead.Load(),
		Rotations:   w.rotationSeq,
	}
	w.mu.Unlock()

	info.LastReadTime = w.lastReadTime.Load()
	return info
}

// checkFile reads what the files under the name have gained: the one it left to
// its end first, then those that came and went since the last check, then the
// one it holds now.
func (w *fileWatcher) checkFile() error {
	w.quiet.Store(nil)
	for {
		named, err := w.stat()
		if err != nil {
			return err
		}
		switch gone := named == nil || w.seen != nil && !os.SameFile(named, w.seen); {
		case w.held != nil && gone:
			if !w.leave(named) {
				return nil
			}
		case w.doubt != nil && gone:
			// Its name left it before it settled: all it will hold is there
			doubt := w.doubt
			info, err := doubt.Stat()
			if err == nil {
				err = w.judge(doubt, info, true)
			}
			if err != nil {
				doubt.Close()
			}
			w.doubt = nil
		case named == nil:
			if w.between(nil) && w.held != nil {
				continue
			}
			if w.unlisted.Load() {
				w.warnOrphan()
			}
			return nil
		default:
			if again, err := w.checkNamed(named); !again {
				return err
			}
		}
	}
}

// stat is the file the name holds now, nil when it holds none
func (w *fileWatcher) stat() (os.FileInfo, error) {
	if w.unlisted.Load() {
		return nil, nil
	}
	info, err := w.dir.Load().Stat(w.name)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return info, err
}

// leave reads on in the file its name left, and lets it go once that is over.
// Its writer may append until it opens the name again, as it has once the name
// holds a line, or once a later file came and went too, which leave then takes.
// A file still growing is waited for up to settleChecks checks, and so is one
// whose name holds nothing yet, or up to lingerChecks when the place is kept:
// for a later one it looks every settleChecks, as it lists the directory.
func (w *fileWatcher) leave(named os.FileInfo) (over bool) {
	left, err := w.held.Stat()
	if err == nil && !leads(w.held, w.position, left.Size(), w.tail) { // rewritten before the name left it
		was := w.held
		if err = w.judge(was, left, true); w.held != was {
			return true
		}
	}
	if err != nil {
		w.letGo("")
		return true
	}
	w.seen = left
	more, err := w.read(w.held, left.Size(), false)
	more = more && err == nil
	if w.holds, w.idle = w.holds+1, w.idle+1; more {
		w.idle = 0
	}
	wait := settleChecks
	if w.trail != nil {
		wait = lingerChecks
	}
	waits := (named == nil || named.Size() == 0) && linked(left) && w.idle < wait
	if waits && w.idle%settleChecks != 1 {
		return false
	}
	next, info, name := w.next(left)
	if next == nil && (waits || more && w.holds < settleChecks) {
		return false
	}
	if left, err := w.held.Stat(); err == nil {
		w.read(w.held, left.Size(), true) // its last line as it is: nothing more comes
	}
	w.letGo(name)
	if next != nil {
		w.startNext(next, info)
	}
	return true
}

// startNext takes a file that stood under the name between two checks
func (w *fileWatcher) startNext(file *os.File, info os.FileInfo) {
	if w.start(file, info, pastHole(file, w.position, info.Size())) != nil {
		file.Close()
		return
	}
	w.rotated()
}

// isCopy reports whether a file no watcher has read is one of another's lines,
// or waits while that one may read it (FileSource.awaited). Once found a copy it
// stays one: all of it was read where it was made.
func (w *fileWatcher) isCopy(file *os.File, info os.FileInfo) (wait, copied bool) {
	if w.awaited == nil {
		return false, false
	}
	wait, of := w.awaited(w, file, info)
	inode := inodeOf(info)
	if of != nil {
		w.copy, w.copyOf = inode, of
	}
	return wait, !wait && inode != 0 && w.copy == inode
}

// checkNamed reads what the name's file has gained, whatever its inode or size,
// and reports whether an earlier one is to be read first
func (w *fileWatcher) checkNamed(info os.FileInfo) (again bool, err error) {
	file := w.held
	if file == nil {
		file = w.doubt
	}
	if file == nil {
		if file, err = openFollowed(w.dir.Load(), w.name); err != nil {
			if os.IsNotExist(err) {
				err = nil
			}
			return false, err
		}
		if info, err = file.Stat(); err != nil { // the file judged is the one opened
			file.Close()
			return false, err
		}
	}
	w.mu.Lock()
	w.size, w.modTime = info.Size(), info.ModTime()
	w.mu.Unlock()
	if file == w.held && w.holds == 0 && w.position >= info.Size() && unchanged(info, w.seen) {
		w.quiet.Store(&info)
		return false, nil
	}
	own := file == w.held
	if err := w.judge(file, info, false); err != nil {
		if own {
			w.letGo("")
		} else {
			file.Close()
			w.doubt = nil
		}
		return false, err
	}
	switch {
	case w.held == nil || w.holds > 0: // in doubt
		return false, nil
	case w.held != file:
		return true, nil
	}
	_, err = w.read(file, info.Size(), false)
	return false, err
}

// judge finds where reading goes on in file, and takes it as held: where another
// watcher got in it; after the lines read last, or the newest of them an edit
// left; else, as after a rotation, at its start, or first in a copy of what the
// lines read last were in. A file lacking the last of them that still changes is
// left in doubt up to settleChecks checks, so a slow rewrite is judged once
// written, unless its name left it. An error leaves the file to the caller.
func (w *fileWatcher) judge(file *os.File, info os.FileInfo, left bool) error {
	size, same, own := info.Size(), w.seen != nil && unchanged(info, w.seen), file == w.held
	w.seen = info
	if !own {
		at, busy, known := w.readers.look(w, file, info)
		if busy {
			return errBusy
		}
		if known {
			w.logger.Info("msg", "File replaced by one another watcher read; resuming where it got",
				"component", "file_watcher", "path", w.directory, "resumed_at", at.Offset, "size", size)
			return w.start(file, info, at.Offset)
		}
	}
	if leads(file, w.position, size, w.tail) {
		if own {
			if w.holds = 0; w.position == 0 && size > 0 && !same {
				w.between(file) // no line of it was read: it may have been copied and emptied since
			}
			return nil
		}
		if w.position == 0 { // as in any file, where nothing was read under the name
			if wait, copied := w.isCopy(file, info); wait {
				return errBusy
			} else if copied {
				return w.start(file, info, size)
			}
		}
		return w.start(file, info, w.position)
	}
	hole, inode := pastHole(file, w.position, size), inodeOf(info)
	decided := inode != 0 && w.anew == inode
	at, which, err := w.find(file, w.position, size)
	switch {
	case err != nil:
		return err
	case decided:
	case which != 0 && !same && !left && w.holds < settleChecks:
		if w.holds++; !own {
			w.doubt = file // open: a rotation meanwhile loses nothing of it
		}
		return nil
	case which >= 0:
		w.logger.Info("msg", "File rewritten; resuming after the newest line read it still holds",
			"component", "file_watcher", "path", w.directory, "position", w.position, "resumed_at", at, "size", size)
		return w.start(file, info, at)
	}
	if !own {
		if wait, copied := w.isCopy(file, info); wait {
			return errBusy
		} else if copied {
			return w.start(file, info, size)
		}
	}
	if copied, was := w.copied(); copied != nil {
		w.anew = inode
		if own {
			w.letGo("")
		} else {
			file.Close()
		}
		if err := w.start(copied, was, w.position); err != nil {
			copied.Close()
		}
		return nil
	}
	if w.between(file) {
		w.anew = inode
		return nil
	}
	w.warnOrphan()
	if err := w.start(file, info, hole); err != nil {
		return err
	}
	w.anew = 0
	w.rotated()
	return nil
}

// between takes, in the place of the name's file, if it has one, the one that
// came after the last one read and went before it was looked at, if there was any
func (w *fileWatcher) between(file *os.File) bool {
	if w.last == nil {
		return false
	}
	next, info, _ := w.next(w.last)
	if next == nil {
		return false
	}
	if file == w.held {
		w.letGo("")
	} else {
		file.Close()
	}
	w.startNext(next, info)
	return true
}

// warnOrphan says once that the file the kept place is in is gone
func (w *fileWatcher) warnOrphan() {
	if w.orphan {
		w.orphan = false
		w.logger.Warn("msg", "The file read before the start is gone: what it held after the place kept, if anything, is lost",
			"component", "file_watcher", "path", w.directory, "position", w.position)
	}
}

// start takes file as held and goes on reading it at a position
func (w *fileWatcher) start(file *os.File, info os.FileInfo, at int64) error {
	tail, err := lastLines(file, at)
	if err != nil {
		return err
	}
	owed, ok := w.readers.take(w, info)
	if !ok {
		return errBusy
	}
	w.mu.Lock()
	w.position, w.tail, w.inode = at, tail, inodeOf(info)
	w.mu.Unlock()
	if owed == nil && w.copyOf != nil && w.copy == w.inode {
		owed = w.copyOf.trail.last()
	}
	w.copy, w.copyOf = 0, nil
	w.held, w.doubt, w.seen, w.holds, w.idle, w.orphan = file, nil, info, 0, 0, false
	// At a file's start the place stays at the end of the one before, by which
	// the next start finds this one, and any between
	if w.trail != nil && at > 0 {
		w.trail.step(w.place(at, tail), owed)
	}
	return nil
}

// letGo closes the file held; whoever finds it under another name, name where it
// has one, goes on where this one got
func (w *fileWatcher) letGo(name string) {
	if w.held == nil {
		return
	}
	w.readers.leave(w, w.place(w.position, w.tail), name != "" && w.follows != nil && w.follows.MatchString(name))
	w.last, _ = w.held.Stat()
	w.held.Close()
	w.held, w.seen, w.holds, w.idle = nil, nil, 0, 0
}

// place is a place in the file held
func (w *fileWatcher) place(at int64, tail []byte) place {
	p := place{Name: w.name, Inode: w.inode, Offset: at, Tail: tail}
	if w.seen != nil {
		p.Time = w.seen.ModTime()
	}
	return p
}

// gone stands for a file that is no more, as of its time
type gone struct {
	os.FileInfo
	at time.Time
}

func (g gone) ModTime() time.Time { return g.at }

// listings bounds how often a directory is listed again as rotations go on in it
const listings = 10

// listed are the regular files of dir with names that start with prefix, as they
// stood at one moment: listed until two in a row agree, since a rotation that
// moves names along meanwhile shows one file twice and hides another
func listed(dir *os.Root, prefix string) map[string]os.FileInfo {
	var files map[string]os.FileInfo
	for range listings {
		d, err := dir.Open(".")
		if err != nil {
			return nil
		}
		names, _ := d.Readdirnames(-1)
		d.Close()
		last := files
		files = make(map[string]os.FileInfo, len(last))
		for _, name := range names {
			if strings.HasPrefix(name, prefix) {
				if info, err := dir.Stat(name); err == nil && info.Mode().IsRegular() {
					files[name] = info
				}
			}
		}
		if last != nil && maps.EqualFunc(last, files, os.SameFile) {
			break
		}
	}
	return files
}

// archive opens the first file, of those that among keeps of the names a rotation
// may have made, the oldest first, that is keeps once open, told whether no
// watcher has read it; nil without one. It begins again where the names moved
// along.
func (w *fileWatcher) archive(among func(files map[string]os.FileInfo) func(name string) bool, is func(file *os.File, info os.FileInfo, unread bool) bool) (*os.File, os.FileInfo) {
again:
	for range listings {
		files := listed(w.dir.Load(), w.stem())
		delete(files, w.name)
		keep := among(files)
		names := slices.DeleteFunc(slices.Collect(maps.Keys(files)), func(name string) bool { return !keep(name) })
		slices.SortFunc(names, func(a, b string) int { return w.order(files, a, b) })
		for _, name := range names {
			file, info, err := w.open(name)
			if err != nil && !os.IsNotExist(err) {
				continue
			}
			if err != nil || !os.SameFile(info, files[name]) {
				if err == nil {
					file.Close()
				}
				continue again
			}
			if _, busy, known := w.readers.look(w, file, info); is(file, info, !busy && !known) {
				return file, info
			}
			file.Close()
		}
		break
	}
	return nil, nil
}

// order compares two archives by when they were written last, and where a file
// time is too coarse to tell by their names
func (w *fileWatcher) order(files map[string]os.FileInfo, a, b string) int {
	return cmp.Or(files[a].ModTime().Compare(files[b].ModTime()), w.named(a, b))
}

// named compares two archives by their names: a stamp grows, a count is the lower
// the newer the file
func (w *fileWatcher) named(a, b string) int {
	if w.counted {
		a, b = b, a
	}
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// next opens the file that stood under the name after left, the one read last,
// and was renamed too before it was looked at: named as left was, but for the
// digits, and later than it. A name that counts an archive itself held only what
// has a higher count now. name is the one left has now, "" for none.
func (w *fileWatcher) next(left os.FileInfo) (file *os.File, info os.FileInfo, name string) {
	file, info = w.archive(func(files map[string]os.FileInfo) func(string) bool {
		name = ""
		for archive, info := range files {
			if os.SameFile(info, left) {
				name = archive
				w.like, w.counted = archivesLike(w.name, archive)
			}
		}
		if name == "" && w.like == nil {
			w.guess(files, left.ModTime())
		}
		return func(archive string) bool {
			info := files[archive]
			switch {
			case w.like == nil || info.Size() == 0 || !w.like.MatchString(archive):
				return false
			case w.like.MatchString(w.name) && w.named(archive, w.name) > 0:
				return false
			case name != "":
				return w.order(files, archive, name) > 0
			}
			return info.ModTime().After(left.ModTime())
		}
	}, func(file *os.File, info os.FileInfo, unread bool) bool {
		if !unread || info.Size() == 0 {
			return false
		}
		wait, copied := w.isCopy(file, info)
		return !wait && !copied && !w.copying(file, info)
	})
	return file, info, name
}

// guess learns the archives' names from the first one later than a time, the file
// that would have told them being gone: the name and a count or a stamp, or a
// stamp within it, and nothing else, as a .gz is no text and app-2.log a log of
// its own
func (w *fileWatcher) guess(files map[string]os.FileInfo, after time.Time) {
	var first string
	for archive, info := range files {
		rest, whole := strings.CutPrefix(archive, w.name)
		if !whole {
			rest = strings.TrimSuffix(strings.TrimPrefix(archive, w.stem()), filepath.Ext(w.name))
		}
		like, counted := archivesLike(w.name, archive)
		if like == nil || counted && !whole || !stamps.MatchString(rest) || !info.ModTime().After(after) {
			continue
		}
		if first == "" || info.ModTime().Before(files[first].ModTime()) {
			first, w.like, w.counted = archive, like, counted
		}
	}
}

// copying reports whether file is a copy, being made or just made, of what the
// name's file holds now: that is read where it is, and nothing came before it
func (w *fileWatcher) copying(file *os.File, info os.FileInfo) bool {
	now, named, err := w.open(w.name)
	if err != nil {
		return false
	}
	defer now.Close()
	// Files that begin alike are none: a rotation renames, and the later one is
	// written later, where it was not seen to empty the name's file
	if w.anew != inodeOf(named) && !info.ModTime().After(named.ModTime()) {
		return false
	}
	end, err := lastLines(file, info.Size())
	return err == nil && leads(now, info.Size(), named.Size(), end)
}

// copied opens a copy of what the file read last held at the position, as
// copytruncate leaves. It is read on from there, and known by that, so that no
// watcher reads it as new. Read already, it is what the next file came after.
func (w *fileWatcher) copied() (*os.File, os.FileInfo) {
	at := w.place(w.position, w.tail)
	return w.archive(func(map[string]os.FileInfo) func(string) bool {
		return func(string) bool { return true }
	}, func(file *os.File, info os.FileInfo, unread bool) bool {
		if !at.in(file, info.Size()) {
			return false
		}
		w.last = info
		return unread
	})
}

// open opens a file of the directory
func (w *fileWatcher) open(name string) (*os.File, os.FileInfo, error) {
	file, err := openFollowed(w.dir.Load(), name)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// archivesLike matches the names a rotation gives the files of name, as it gave
// one of them archive: the same but for the digits between what both names have
// in common. A long run of them, a date or a time, keeps its length, a short one
// need not, and a count may follow. nil without a digit there; counted is whether
// they are a count alone.
func archivesLike(name, archive string) (like *regexp.Regexp, counted bool) {
	start := 0
	for start < min(len(name), len(archive)) && name[start] == archive[start] {
		start++
	}
	end := 0
	for end < min(len(name), len(archive))-start && name[len(name)-1-end] == archive[len(archive)-1-end] {
		end++
	}
	stamp := archive[start : len(archive)-end]
	if !digits.MatchString(stamp) {
		return nil, false
	}
	if long := counts.ReplaceAllString(stamp, ""); digits.MatchString(long) {
		stamp = long
	}
	var names strings.Builder
	names.WriteString("^" + regexp.QuoteMeta(archive[:start]))
	at, runs := 0, digits.FindAllStringIndex(stamp, -1)
	for _, run := range runs {
		names.WriteString(regexp.QuoteMeta(stamp[at:run[0]]))
		if n := run[1] - run[0]; n < 6 {
			names.WriteString("[0-9]{1,5}")
		} else {
			fmt.Fprintf(&names, "[0-9]{%d}", n)
		}
		at = run[1]
	}
	names.WriteString(regexp.QuoteMeta(stamp[at:]) + "(?:[-_.][0-9]{1,5})*" + regexp.QuoteMeta(archive[len(archive)-end:]) + "$")
	return regexp.MustCompile(names.String()), len(runs) == 1 && runs[0][1]-runs[0][0] < 6
}

var (
	digits = regexp.MustCompile(`[0-9]+`)
	stamps = regexp.MustCompile(`^[-_.][-_.0-9TZ]*$`)
	counts = regexp.MustCompile(`(?:[-_.][0-9]{1,5})+$`)
)

// scanBufs are what a check's scanner starts with: one that finds lines would
// otherwise allocate 64 KiB. A longer line grows a buffer of the scanner's own.
var scanBufs = sync.Pool{New: func() any { return new([64 << 10]byte) }}

// read sends the lines file holds from position to size, readPerCheck at most,
// and reports whether it sent any or waits on one: a last line still being
// written is left for its newline, settleChecks checks without the file
// growing at most, unless flush.
func (w *fileWatcher) read(file *os.File, size int64, flush bool) (bool, error) {
	pos := w.position
	limit := min(size, pos+readPerCheck)
	if limit <= pos {
		return false, nil
	}
	buf := scanBufs.Get().(*[64 << 10]byte)
	defer scanBufs.Put(buf)
	end := limit
	if !flush {
		var err error
		if end, err = lineEnd(file, pos, limit, buf[:4<<10]); err != nil {
			return false, err
		}
		if end < limit && limit == size {
			if size != w.tailSize {
				w.tailSize, w.tailWaits = size, 0
			} else if w.tailWaits++; w.tailWaits >= settleChecks {
				end = limit // waited out: sent as it is
			}
		}
		if end == pos {
			return true, nil
		}
	}
	tail, err := lastLines(file, end)
	if err != nil {
		return false, err
	}

	at := pos // the end of the lines scanned
	scanner := bufio.NewScanner(io.NewSectionReader(file, pos, end-pos))
	scanner.Buffer(buf[:0], core.MaxLogEntryBytes)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		advance, line, err := scanLinesCapped(data, atEOF)
		at += int64(advance)
		return advance, line, err
	})
	for scanner.Scan() {
		if len(bytes.TrimLeft(scanner.Bytes(), "\x00")) == 0 {
			continue // empty, or a hole's NULs, which nothing wrote
		}
		line := scanner.Text()

		entry := w.parseLine(line)
		entry.RawSize = int64(len(line))

		if w.batch = append(w.batch, entry); len(w.batch) == core.BatchEntries && at < end {
			var mark []byte
			if w.trail != nil { // else only the last is gone on from
				if mark, err = lastLines(file, at); err != nil {
					return true, err
				}
			}
			w.send(at, mark)
		}
	}
	if at < end { // cut short under the read, or it failed: the next check goes on from here
		if tail, err = lastLines(file, at); err != nil {
			return true, err
		}
	}
	w.send(at, tail)
	return true, scanner.Err()
}

// send hands over the entries read, which end at a place of the file held. They
// are on their way before the position says that they were read.
func (w *fileWatcher) send(at int64, tail []byte) {
	switch {
	case w.trail == nil:
	case len(w.batch) == 0:
		w.trail.step(w.place(at, tail), nil)
	default:
		receipt := w.trail.ask(w.place(at, tail), len(w.batch))
		for i := range w.batch {
			w.batch[i].Receipt = receipt
		}
	}
	w.mu.Lock()
	w.position, w.tail = at, tail
	w.mu.Unlock()
	if len(w.batch) == 0 {
		return
	}
	w.callback(w.batch)
	w.entriesRead.Add(uint64(len(w.batch)))
	w.lastReadTime.Store(time.Now())
	clear(w.batch) // the lines are the subscribers' now
	w.batch = w.batch[:0]
}

// rotated counts a rotation and says so, in lw's log and to the pipeline
func (w *fileWatcher) rotated() {
	w.mu.Lock()
	w.rotationSeq++
	seq := w.rotationSeq
	w.mu.Unlock()

	w.callback([]core.LogEntry{{
		Time:    time.Now(),
		Source:  w.name,
		Level:   "INFO",
		Message: fmt.Sprintf("Log rotation detected (#%d): the file starts anew", seq),
	}})
	w.logger.Info("msg", "Log rotation detected",
		"component", "file_watcher",
		"directory", w.directory,
		"sequence", seq)
}

// leads reports whether the file holds tail just before pos
func leads(file *os.File, pos, size int64, tail []byte) bool {
	if pos > size {
		return false
	}
	got, err := readAt(file, pos-int64(len(tail)), int64(len(tail)))
	return err == nil && bytes.Equal(got, tail)
}

// find is where reading resumes in a file an edit rewrote: after the newest of
// the lines read last that its last findWithin bytes still hold, each matched
// whole, the file's start counting as a newline. which counts back from the
// newest, -1 where none is.
func (w *fileWatcher) find(file *os.File, pos, size int64) (at int64, which int, err error) {
	lo := max(0, size-findWithin)
	buf, err := readAt(file, lo, size-lo)
	if err != nil {
		return 0, -1, err
	}
	if lo == 0 {
		buf, lo = append([]byte{'\n'}, buf...), -1
	}
	end := len(w.tail)
	if end > 0 && w.tail[end-1] != '\n' { // a line still being written is no mark
		end, which = bytes.LastIndexByte(w.tail, '\n')+1, 1
	}
	for ; end > 0; which++ {
		start := bytes.LastIndexByte(w.tail[:end-1], '\n')
		line := w.tail[max(0, start):end]
		if start < 0 && pos == int64(len(w.tail)) {
			line = append([]byte{'\n'}, line...)
		}
		if len(bytes.TrimSpace(line)) > 0 {
			if i := bytes.LastIndex(buf, line); i >= 0 {
				return lo + int64(i+len(line)), which, nil
			}
		}
		end = start + 1
	}
	return 0, -1, nil
}

// pastHole is where a rotated file is read from: its start, or its first data
// past the position when the bytes before it are NUL, the hole copytruncate
// leaves under a writer that does not append and goes on at its offset. It
// walks readPerCheck of the hole at most; the reads after skip the rest.
func pastHole(file *os.File, pos, size int64) int64 {
	at := min(pos, size)
	for _, from := range []int64{0, max(0, at-holeProbe)} {
		if b, err := readAt(file, from, min(at-from, holeProbe)); err != nil || len(b) == 0 || len(bytes.Trim(b, "\x00")) > 0 {
			return 0
		}
	}
	buf := make([]byte, holeProbe)
	for end := at + min(size-at, readPerCheck); at < end; {
		n, err := file.ReadAt(buf[:min(int64(len(buf)), end-at)], at)
		if i := bytes.IndexFunc(buf[:n], func(r rune) bool { return r != 0 }); i >= 0 {
			return at + int64(i)
		}
		if at += int64(n); err != nil {
			break
		}
	}
	return at
}

// lineEnd is where the last whole line of [pos, end) ends, pos when it holds
// none. Bytes after it that are a line's worth, core.MaxLogEntryBytes, wait
// for no newline: they continue in the next entry, so end is returned. buf is
// scratch.
func lineEnd(file *os.File, pos, end int64, buf []byte) (int64, error) {
	for at := end; at > pos; {
		n := min(int64(len(buf)), at-pos)
		at -= n
		if got, err := file.ReadAt(buf[:n], at); err != nil && err != io.EOF {
			return 0, err
		} else if int64(got) < n {
			return pos, nil // cut short under the read: the next check judges the file again
		}
		if i := bytes.LastIndexByte(buf[:n], '\n'); i >= 0 {
			return at + int64(i) + 1, nil
		}
		if end-at >= core.MaxLogEntryBytes {
			return end, nil
		}
	}
	return pos, nil
}

// lastLines are the lines that end at end, tailLines and tailBytes at most,
// each with the newline before it so that it is found only whole
func lastLines(file *os.File, end int64) ([]byte, error) {
	n := min(end, tailBytes)
	buf, err := readAt(file, end-n, n)
	cut := 0
	if end > n { // the first line is cut: from the newline after it
		cut = max(0, bytes.IndexByte(buf[:max(0, len(buf)-1)], '\n'))
	}
	for i, lines := len(buf)-2, 0; i > cut; i-- {
		if buf[i] == '\n' {
			if lines++; lines == tailLines {
				cut = i
				break
			}
		}
	}
	return buf[cut:], err
}

// readAt reads n bytes at off, fewer where the file ends first
func readAt(file *os.File, off, n int64) ([]byte, error) {
	buf := make([]byte, n)
	got, err := file.ReadAt(buf, off)
	if err == io.EOF {
		err = nil
	}
	return buf[:got], err
}

// inodeOf is the file's inode, 0 where the platform gives none
func inodeOf(info os.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

// scanLinesCapped is bufio.ScanLines, except that a line longer than
// core.MaxLogEntryBytes continues in the next one, as on the console source:
// the scanner would otherwise stop at it and every poll re-read the lines before.
func scanLinesCapped(data []byte, atEOF bool) (int, []byte, error) {
	advance, token, err := bufio.ScanLines(data, atEOF)
	if advance == 0 && token == nil && err == nil && len(data) >= core.MaxLogEntryBytes {
		return core.MaxLogEntryBytes, data[:core.MaxLogEntryBytes], nil
	}
	return advance, token, err
}

// openFollowed opens a followed file in dir without waiting on it: a FIFO put
// in its place would block the open until a writer came, holding the watcher,
// or the source's lock, and with them Stop and a reload. Only a regular file
// is kept, as lixenwraith/log's openLogPath keeps one; a link leaving dir, or
// absolute, fails as "path escapes from parent".
func openFollowed(dir *os.Root, name string) (*os.File, error) {
	file, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		file.Close()
		if err == nil {
			err = fmt.Errorf("%s is not a regular file", file.Name())
		}
		return nil, err
	}
	return file, nil
}

// linked reports whether the file still has a name somewhere: a deleted one is
// not waited on, as that would keep its space from the disk
func linked(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return !ok || stat.Nlink > 0
}

// initPosition takes the file at the watcher's first position: where another
// watcher got in it, or its start, or its end
func (w *fileWatcher) initPosition() error {
	file, err := openFollowed(w.dir.Load(), w.name)
	if err != nil {
		if os.IsNotExist(err) {
			w.mu.Lock()
			w.position, w.modTime = 0, time.Now()
			w.mu.Unlock()
			w.placed = true
			return nil
		}
		return err
	}
	info, err := file.Stat()
	if err == nil {
		at, busy, known := w.readers.look(w, file, info)
		wait, copied := busy, false
		if !busy && !known && !w.early {
			wait, copied = w.isCopy(file, info)
		}
		switch {
		case known:
		case wait:
			err = errBusy
		case copied || w.position < 0:
			at.Offset = info.Size()
		default:
			at.Offset = w.position
		}
		if err == nil {
			err = w.start(file, info, at.Offset)
		}
	}
	if err != nil {
		file.Close()
		return err
	}
	w.mu.Lock()
	w.size, w.modTime = info.Size(), info.ModTime()
	w.mu.Unlock()
	w.placed = true
	return nil
}

// resume has the watcher go on from a place kept on disk. found names the file
// with its inode now, "" for none: it is the one the place is in when it holds
// the lines before there. Else that one is gone, or the name's file, emptied by a
// copytruncate, and what came after it is told by its time. False says that the
// file has another name by now.
func (w *fileWatcher) resume(p place, found string) bool {
	w.position, w.tail, w.inode, w.placed = p.Offset, p.Tail, p.Inode, true
	w.last, w.orphan = gone{at: p.Time}, true
	if found == "" {
		return true
	}
	file, info, err := w.open(found)
	switch {
	case os.IsNotExist(err) || err == nil && inodeOf(info) != p.Inode:
		if err == nil {
			file.Close()
		}
		return false
	case err != nil:
		return true
	}
	in := p.in(file, info.Size())
	if in {
		w.last, w.orphan = info, false
	}
	if in || found == w.name {
		if _, ok := w.readers.take(w, info); ok {
			w.held, w.seen, w.holds = file, info, 1 // not judged yet: it may be shorter than it was
			return true
		}
	}
	file.Close()
	return true
}

// stem is the name without its extension: what a rotation keeps of it at least
func (w *fileWatcher) stem() string { return strings.TrimSuffix(w.name, filepath.Ext(w.name)) }

// parseLine converts a line into an entry, as JSON when nothing would be lost
func (w *fileWatcher) parseLine(line string) core.LogEntry {
	if w.raw {
		return core.LogEntry{
			Time:    time.Now(),
			Source:  w.name,
			Level:   source.ExtractLogLevel(line),
			Message: line,
		}
	}

	if entry, ok := w.parseJSON(line); ok {
		return entry
	}

	return core.LogEntry{
		Time:    time.Now(),
		Source:  w.name,
		Level:   source.ExtractLogLevel(line),
		Message: line,
	}
}

// parseJSON decodes a line into the entry envelope. A top-level key LogEntry
// cannot carry, or one named twice, refuses the whole line, so a richer record
// reaches the pipeline as text rather than silently reduced to the four keys
// kept here. The keys are read first: zap, slog and logrus lines carry others
// and cost no decode.
func (w *fileWatcher) parseJSON(line string) (core.LogEntry, bool) {
	vals, ok := envelope(line)
	if !ok {
		return core.LogEntry{}, false
	}
	entry := core.LogEntry{Time: time.Now(), Source: w.name}
	// Strings without an escape are the line's own bytes, and fields are
	// kept as written once they are valid: no decode. Any other line is
	// decoded whole, which also refuses what the reading of its keys passed.
	ts, plainTime := plainString(vals[0])
	level, plainLevel := plainString(vals[1])
	msg, plainMsg := plainString(vals[2])
	var fields json.RawMessage
	if vals[3] != "" {
		fields = json.RawMessage(vals[3])
	}
	if plainTime && plainLevel && plainMsg && (fields == nil || json.Valid(fields)) {
		entry.Level, entry.Message, entry.Fields = level, msg, fields
	} else {
		var env struct {
			Time   json.RawMessage `json:"time"`
			Level  string          `json:"level"`
			Msg    string          `json:"msg"`
			Fields json.RawMessage `json:"fields"`
		}
		if json.Unmarshal([]byte(line), &env) != nil {
			return core.LogEntry{}, false
		}
		entry.Level, entry.Message, entry.Fields = env.Level, env.Msg, env.Fields
		if ts = ""; env.Time != nil {
			_ = json.Unmarshal(env.Time, &ts) // a time that is no string is none
		}
	}
	// A zero time would mark an event without its entry, which a chain sink
	// rebuilds from the payload
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil && !t.IsZero() {
		entry.Time = t
	}
	return entry, true
}

// plainString is the text of a JSON string that holds it as it is, with no
// escape, control byte or invalid UTF-8; an absent value is the empty string
func plainString(v string) (string, bool) {
	if v == "" {
		return "", true
	}
	if len(v) < 2 || v[0] != '"' {
		return "", false
	}
	v = v[1 : len(v)-1]
	ascii := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < ' ' || c == '\\' {
			return "", false
		}
		ascii = ascii && c < utf8.RuneSelf
	}
	return v, ascii || utf8.ValidString(v)
}

// envelopeNames are the keys parseJSON keeps
var envelopeNames = [...]string{"time", "level", "msg", "fields"}

// envelope gives the value of each of envelopeNames as line writes it, "" for
// one it lacks, when line is an object of those keys alone, each at most
// once, with nothing after it. It reads valid JSON exactly; a line that is
// not may pass, with values that are not either.
func envelope(line string) (vals [len(envelopeNames)]string, ok bool) {
	if len(line) == 0 || line[0] != '{' {
		return vals, false
	}
	for i := 1; ; i++ { // i++ steps past each comma
		if i = jsonSpace(line, i); i >= len(line) || line[i] != '"' {
			return vals, false // {} too, an envelope of nothing
		}
		end := jsonValueEnd(line, i)
		if end < 0 {
			return vals, false
		}
		name := line[i+1 : end-1]
		if strings.IndexByte(name, '\\') >= 0 {
			var unquoted string
			if json.Unmarshal([]byte(line[i:end]), &unquoted) != nil {
				return vals, false
			}
			name = unquoted
		}
		k := slices.Index(envelopeNames[:], name)
		if k < 0 || vals[k] != "" {
			return vals, false
		}
		if i = jsonSpace(line, end); i >= len(line) || line[i] != ':' {
			return vals, false
		}
		start := jsonSpace(line, i+1)
		if i = jsonValueEnd(line, start); i < 0 {
			return vals, false
		}
		vals[k] = line[start:i]
		if i = jsonSpace(line, i); i >= len(line) || line[i] != ',' {
			return vals, i < len(line) && line[i] == '}' && jsonSpace(line, i+1) == len(line)
		}
	}
}

// jsonValueEnd is the index past the JSON value at s[i], or -1 when there is
// none. Objects and arrays are matched by depth alone.
func jsonValueEnd(s string, i int) int {
	if i >= len(s) {
		return -1
	}
	switch s[i] {
	case '"':
		for j := i + 1; j < len(s); j++ {
			switch s[j] {
			case '\\':
				j++
			case '"':
				return j + 1
			}
		}
		return -1
	case '{', '[':
		depth := 0
		for j := i; j < len(s); j++ {
			switch s[j] {
			case '"':
				if j = jsonValueEnd(s, j) - 1; j < 0 {
					return -1
				}
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return -1
	}
	for j := i; j < len(s); j++ {
		switch s[j] {
		case ',', '}', ']', ' ', '\t', '\r', '\n':
			if j == i {
				return -1
			}
			return j
		}
	}
	return len(s)
}

func jsonSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
		i++
	}
	return i
}
