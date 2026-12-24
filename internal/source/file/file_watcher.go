package file

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// fileWatcher tails a single file, handles rotations, and sends new lines to a callback
type fileWatcher struct {
	directory    string                   // the file's path, for logs and stats
	dir          *atomic.Pointer[os.Root] // the source's directory, which the file opens in
	name         string                   // the file's name in it
	callback     func([]core.LogEntry)    // takes the entries of a read, core.BatchEntries at most
	batch        []core.LogEntry          // those read and not yet handed over; watch's
	raw          bool
	position     int64
	size         int64
	inode        uint64 // the file position is in, set once a check has judged it
	modTime      time.Time
	mu           sync.Mutex
	stopped      bool
	rotationSeq  int64
	prevInode    uint64
	prevPosition int64
	prevTail     []byte
	entriesRead  atomic.Uint64
	lastReadTime core.AtomicTime
	logger       *log.Logger
	failed       string                      // the last check's error, "" for none; watch's
	tail         []byte                      // the lines before position (lastLines), set with it under mu
	seen         os.FileInfo                 // the file as the last check found it, held's while there is one; watch's
	holds        int                         // checks waited for the file to settle, or for held to stop growing; watch's
	held         *os.File                    // the file inode is, open from the check that judged it; watch's
	tailSize     int64                       // the file's size when its last line, unterminated, was last seen to grow; watch's
	tailWaits    int                         // checks since, up to settleChecks; watch's
	taken        bool                        // another watcher goes on reading inode from where this one got; under mu
	wake         chan struct{}               // the source's poll, or stop: time for a check
	quiet        atomic.Pointer[os.FileInfo] // the file as a check left it, read to its end; nil while there is more to do
	// how far another watcher of the source read a file (FileSource.othersOf)
	others func(*os.File, os.FileInfo) (int64, bool)
}

// newFileWatcher creates a new watcher for the file at path in dir.
// A start position of 0 reads an existing file whole; -1 seeks to its end.
func newFileWatcher(dir *atomic.Pointer[os.Root], directory string, raw, fromStart bool, callback func([]core.LogEntry), logger *log.Logger) *fileWatcher {
	position := int64(-1)
	if fromStart {
		position = 0
	}
	w := &fileWatcher{
		directory: directory,
		dir:       dir,
		name:      filepath.Base(directory),
		callback:  callback,
		raw:       raw,
		position:  position,
		logger:    logger,
		wake:      make(chan struct{}, 1),
		others:    func(*os.File, os.FileInfo) (int64, bool) { return 0, false },
	}
	return w
}

// watch follows the file until ctx ends or stop: it finds where to start,
// again each check until the file opens, then reads what the file gains. A
// check runs when the source's poll finds the file changed, or not yet quiet.
func (w *fileWatcher) watch(ctx context.Context) error {
	defer func() {
		if w.held != nil {
			w.held.Close()
		}
	}()

	check := w.initPosition
	for {
		err := check()
		if err == nil {
			check = w.checkFile
		}
		w.note(err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.wake:
			if w.isStopped() {
				return nil
			}
		}
	}
}

// poke has watch run a check, unless the file is as the last one left it,
// read to its end: a quiet file costs the source's poll one stat, and its
// watcher no wake
func (w *fileWatcher) poke() {
	if seen := w.quiet.Load(); seen != nil {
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

func (w *fileWatcher) stop() {
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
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

// checkFile reads what the file has gained, whatever its inode or size: after
// a rewrite, past the newest line read it still holds; with none, from where
// another watcher of the file got, or else from the start, as a rotation. A
// file lacking the last line read that still changes is held up to
// settleChecks, so a slow rewrite is judged once written.
func (w *fileWatcher) checkFile() error {
	w.quiet.Store(nil)
	info, err := w.dir.Load().Stat(w.name)
	if w.held != nil && (err != nil || !os.SameFile(info, w.seen)) {
		// The name left the file being read: a rotation renamed or removed it,
		// and its writer may append until it reopens. It is read to its end
		// first, and on while it grows, up to settleChecks checks.
		if left, serr := w.held.Stat(); serr == nil {
			if w.holds < settleChecks {
				if more, rerr := w.read(w.held, left.Size(), true, false); rerr == nil && more {
					w.holds++
					return nil
				}
			}
			w.read(w.held, left.Size(), true, true) // its last line as it is: nothing more comes
		}
		w.held.Close()
		w.held, w.holds = nil, 0
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	file := w.held
	if file == nil {
		if file, err = openFollowed(w.dir.Load(), w.name); err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		defer func() {
			if file != w.held {
				file.Close()
			}
		}()
		if info, err = file.Stat(); err != nil { // the file judged is the one opened
			return err
		}
	}
	size, same := info.Size(), w.seen != nil && unchanged(info, w.seen)
	w.seen = info

	w.mu.Lock()
	pos := w.position
	w.size, w.modTime = size, info.ModTime()
	w.mu.Unlock()
	if same && pos >= size && w.holds == 0 {
		w.quiet.Store(&info)
		return nil
	}

	rotated, lost, tail := false, false, w.tail
	if !leads(file, pos, size, w.tail) {
		at, which, err := w.find(file, pos, size)
		if err != nil {
			return err
		}
		switch {
		case which != 0 && !same && w.holds < settleChecks:
			w.holds++
			return nil
		case which < 0:
			// as a rotation shifts archives along their names, each watcher
			// finds the file the one before it read
			if p, read := w.others(file, info); read {
				at = p
				w.logger.Info("msg", "File replaced by one another watcher read; resuming where it got",
					"component", "file_watcher", "path", w.directory, "resumed_at", at, "size", size)
			} else {
				rotated, at = true, pastHole(file, pos, size)
			}
			lost = true
		default:
			w.logger.Info("msg", "File rewritten; resuming after the newest line read it still holds",
				"component", "file_watcher", "path", w.directory, "position", pos, "resumed_at", at, "size", size)
		}
		pos = at
		if tail, err = lastLines(file, pos); err != nil {
			return err
		}
	}
	w.mu.Lock()
	if lost {
		// Retained for the source: the renamed file is about to be found under
		// its archive name, and only this says how much of it was read.
		w.prevInode, w.prevPosition, w.prevTail = w.inode, w.position, w.tail
	}
	if inode := inodeOf(info); inode != w.inode {
		w.inode, w.taken = inode, false
	}
	w.position, w.tail = pos, tail
	w.mu.Unlock()
	w.held, w.holds = file, 0
	if rotated {
		w.rotated()
	}
	_, err = w.read(file, size, false, false)
	return err
}

// scanBufs are what a check's scanner starts with: one that finds lines would
// otherwise allocate 64 KiB. A longer line grows a buffer of the scanner's own.
var scanBufs = sync.Pool{New: func() any { return new([64 << 10]byte) }}

// read sends the lines file holds from position to size, readPerCheck at most,
// and reports whether it sent any or waits on one: a last line still being
// written is left for its newline, settleChecks checks without the file
// growing at most, unless flush. position moves on first, so a watcher that
// goes on reading the file meanwhile starts after the lines sent.
func (w *fileWatcher) read(file *os.File, size int64, left, flush bool) (bool, error) {
	w.mu.Lock()
	pos := w.position
	w.mu.Unlock()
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
	w.mu.Lock()
	// Once the name has left the file, and another watcher has taken it on,
	// this one reads it no more
	if left && w.taken {
		w.mu.Unlock()
		return false, nil
	}
	w.position, w.tail = end, tail
	w.mu.Unlock()

	scanner := bufio.NewScanner(io.NewSectionReader(file, pos, end-pos))
	scanner.Buffer(buf[:0], core.MaxLogEntryBytes)
	scanner.Split(scanLinesCapped)
	for scanner.Scan() {
		if len(bytes.TrimLeft(scanner.Bytes(), "\x00")) == 0 {
			continue // empty, or a hole's NULs, which nothing wrote
		}
		line := scanner.Text()

		entry := w.parseLine(line)
		entry.RawSize = int64(len(line))

		if w.batch = append(w.batch, entry); len(w.batch) == core.BatchEntries {
			w.send()
		}
	}
	w.send()
	return true, scanner.Err()
}

// send hands over the entries read
func (w *fileWatcher) send() {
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

// initPosition records the file's metadata and its marks and, unless the
// watcher was created to read from the start, sets the read position to the end.
func (w *fileWatcher) initPosition() error {
	file, err := openFollowed(w.dir.Load(), w.name)
	if err != nil {
		if os.IsNotExist(err) {
			w.mu.Lock()
			w.position = 0
			w.size = 0
			w.modTime = time.Now()
			w.inode = 0
			w.mu.Unlock()
			return nil
		}
		return err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}

	w.mu.Lock()
	w.size = info.Size()
	w.modTime = info.ModTime()
	w.inode = inodeOf(info)
	w.seen = info
	if w.position == -1 || w.position > w.size { // a resumed position past the end is not this file's
		w.position = w.size
	}
	w.tail, err = lastLines(file, w.position)
	w.mu.Unlock()
	if err != nil {
		file.Close()
		return err
	}
	w.held = file
	return nil
}

// resumeAt reports how far this watcher read file, if file still holds the
// lines it read last before there. The asker goes on from there, so once the
// name leaves the file this watcher reads it no more.
func (w *fileWatcher) resumeAt(file *os.File, info os.FileInfo) (int64, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	inode := inodeOf(info)
	position, tail, ok := w.readTo(inode)
	if !ok || !leads(file, position, info.Size(), tail) {
		return 0, false
	}
	w.taken = w.taken || inode == w.inode
	return position, true
}

// readTo reports how far this watcher read the given inode, and the lines it
// read last before there: the file it tails now, as last judged (not one a held
// check has yet to), or the one a rotation renamed out from under it. Callers
// hold mu.
func (w *fileWatcher) readTo(inode uint64) (int64, []byte, bool) {
	switch {
	case inode == 0:
	case inode == w.inode:
		return w.position, w.tail, true
	case inode == w.prevInode:
		return w.prevPosition, w.prevTail, true
	}
	return 0, nil, false
}

func (w *fileWatcher) isStopped() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stopped
}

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
