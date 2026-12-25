package file

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/testutil"

	"github.com/lixenwraith/log"
)

// A file source never follows the file lw's stdout or stderr is: `lw > out.log`
// in the directory it follows would read its own output back, endlessly
func TestFileSourceSkipsItsOwnOutput(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "app.log"), "")
	testutil.WriteFile(t, filepath.Join(dir, "out.log"), "")
	own, err := os.Stat(filepath.Join(dir, "out.log"))
	if err != nil {
		t.Fatal(err)
	}
	source := &FileSource{
		config:     &config.FileSourceOptions{Directory: dir, Pattern: "*.log"},
		match:      regexp.MustCompile(globToRegex("*.log")),
		own:        []os.FileInfo{own},
		ownSkipped: map[string]bool{},
		watchers:   map[string]*fileWatcher{},
		logger:     log.NewLogger(),
	}
	source.ctx, source.cancel = context.WithCancel(t.Context())
	defer source.wg.Wait()
	defer source.cancel()
	source.checkTargets()
	source.mu.RLock()
	defer source.mu.RUnlock()
	if _, followed := source.watchers[filepath.Join(dir, "app.log")]; !followed || len(source.watchers) != 1 || source.capped {
		t.Fatalf("watchers %v, capped %v; want app.log alone", slices.Collect(maps.Keys(source.watchers)), source.capped)
	}
}

// A full pipeline slows the reading instead of losing lines: a file read from
// its start, past what the subscriber queue holds, arrives whole and in order
func TestAFullPipelineSlowsTheReadingInsteadOfLosingLines(t *testing.T) {
	const n = 3000
	dir := t.TempDir()
	var file strings.Builder
	for i := range n {
		fmt.Fprintf(&file, "line %d\n", i)
	}
	testutil.WriteFile(t, filepath.Join(dir, "app.log"), file.String())
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	src, err := NewFileSourcePlugin("file", map[string]any{"directory": dir, "from": "start"}, log.NewLogger(), session.NewProxy(manager, "file"))
	if err != nil {
		t.Fatal(err)
	}
	entries := src.Subscribe()
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	for deadline := time.Now().Add(2 * time.Second); src.GetStats().TotalEntries <= uint64(entries.Limit()); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the file was not read past a full queue")
		}
	}
	arrived := testutil.Each(t, entries)
	for i := range n {
		select {
		case e := <-arrived:
			if want := fmt.Sprintf("line %d", i); e.Message != want {
				t.Fatalf("entry %d is %q, want %q", i, e.Message, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("entry %d of %d never arrived", i, n)
		}
	}
}

// A directory the source cannot read is logged when that starts and when it
// ends, not on every check: a missing one at info, as it may yet be made,
// any other failure at warn
func TestUnreadableDirectoryIsLoggedOncePerChange(t *testing.T) {
	logger, out := txtLogger(t)
	dir := filepath.Join(t.TempDir(), "logs")
	source := &FileSource{config: &config.FileSourceOptions{Directory: dir, Pattern: "*"}, match: regexp.MustCompile(globToRegex("*")),
		watchers: map[string]*fileWatcher{}, logger: logger}
	checksAfter := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			source.checkTargets()
		}
	}
	checksAfter(nil)
	checksAfter(os.Mkdir(dir, 0o700))
	checksAfter(errors.Join(os.Remove(dir), os.WriteFile(dir, nil, 0o600)))
	if err := logger.Flush(time.Second); err != nil {
		t.Fatal(err)
	}
	lines := slices.Collect(strings.Lines(out.String()))
	want := [][2]string{{"INFO", "Waiting for directory"}, {"INFO", "Directory readable"}, {"WARN", "Cannot read directory"}}
	for i, w := range want {
		if len(lines) != len(want) || !strings.Contains(lines[i], " "+w[0]+" ") || !strings.Contains(lines[i], w[1]) {
			t.Fatalf("logged:\n%swant %v", out.String(), want)
		}
	}
}

// A file the source cannot open, from its watcher's start or later, is logged
// as that starts, not on every check, and read once it opens: the watcher goes
// on
func TestUnreadableFileIsLoggedOnceAndWaitedFor(t *testing.T) {
	logger, out := txtLogger(t)
	path := filepath.Join(t.TempDir(), "a.log")
	block := func() error { return errors.Join(os.RemoveAll(path), os.Mkdir(path, 0o700)) } // no file to follow
	read := make(chan string, 10)
	w := newFileWatcher(dirOf(t, path), path, true, true, each(func(e core.LogEntry) { read <- e.Message }), logger)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	if err := block(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- w.watch(ctx) }()
	go func() { // the source's poll
		for ctx.Err() == nil {
			w.poke()
			time.Sleep(core.FileWatcherPollInterval)
		}
	}()
	time.Sleep(4 * core.FileWatcherPollInterval)
	if err := errors.Join(os.Remove(path), os.WriteFile(path, []byte("first\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-read:
	case <-time.After(time.Second):
		t.Fatal("not read once it opened")
	}
	if err := block(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4 * core.FileWatcherPollInterval)
	cancel()
	<-done
	if err := logger.Flush(time.Second); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 2 || strings.Count(out.String(), " WARN ") != 2 || strings.Count(out.String(), "Cannot read file") != 2 {
		t.Fatalf("logged:\n%swant Cannot read file twice", out.String())
	}
}

// A FIFO under the pattern is not followed, and one put where a followed file
// was is refused, not waited on: its open would block until a writer came,
// holding the watcher or the source's lock, and with them Stop and a reload
func TestFIFOUnderThePatternIsNotWaitedOn(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "app.log"), "")
	fifo := filepath.Join(dir, "evil.log")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	source := &FileSource{config: &config.FileSourceOptions{Directory: dir, Pattern: "*.log"}, match: regexp.MustCompile(globToRegex("*.log")),
		watchers: map[string]*fileWatcher{}, logger: log.NewLogger()}
	files, err := source.scanFile()
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != "app.log" {
		t.Fatalf("scanFile = %v, %v; want app.log alone", files, err)
	}
	done := make(chan error)
	go func() {
		source.readPosition(fifo)
		w := newFileWatcher(&source.dir, fifo, true, false, func([]core.LogEntry) {}, log.NewLogger())
		done <- w.initPosition()
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("a FIFO opened as a followed file: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opening a FIFO waited for a writer")
	}
}

// txtLogger logs txt lines into the buffer it returns, read after Flush
func txtLogger(t *testing.T) (*log.Logger, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	logger := log.NewLogger()
	logger.SetConsoleWriter(out)
	cfg := log.DefaultConfig()
	cfg.Format = "txt"
	if err := logger.ApplyConfig(cfg); err != nil || logger.Start() != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Shutdown() })
	return logger, out
}

// dirOf holds the directory of path open, as a source does for its watchers
func dirOf(t *testing.T, path string) *atomic.Pointer[os.Root] {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	dir := new(atomic.Pointer[os.Root])
	dir.Store(root)
	return dir
}

// A link in the followed directory leads only to a file within it: one
// leaving it, or an absolute one, is not followed
func TestLinkIsFollowedOnlyWithinTheDirectory(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "logs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(dir, "app.log"), "")
	testutil.WriteFile(t, filepath.Join(base, "secret"), "")
	links := map[string]string{"inside.log": "app.log", "outside.log": "../secret", "absolute.log": filepath.Join(dir, "app.log")}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	root := dirOf(t, filepath.Join(dir, "app.log")).Load()
	for name := range links {
		file, err := openFollowed(root, name)
		if (err == nil) != (name == "inside.log") {
			t.Errorf("%s: %v", name, err)
		}
		if file != nil {
			file.Close()
		}
	}
}

func TestStoppedWatcherReturnsNormally(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.jsonl")
	testutil.WriteFile(t, path, "")
	watcher := newFileWatcher(dirOf(t, path), path, true, true, func([]core.LogEntry) {}, nil)
	watcher.stop()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := watcher.watch(ctx); err != nil {
		t.Fatalf("stopped watcher returned error: %v", err)
	}
}

func TestRemoveWatcherPreservesReplacement(t *testing.T) {
	oldWatcher := &fileWatcher{}
	replacement := &fileWatcher{}
	source := &FileSource{
		watchers: map[string]*fileWatcher{
			"session.jsonl": replacement,
		},
	}

	source.removeWatcher("session.jsonl", oldWatcher)
	if got := source.watchers["session.jsonl"]; got != replacement {
		t.Fatalf("replacement watcher = %p, want %p", got, replacement)
	}

	source.removeWatcher("session.jsonl", replacement)
	if _, exists := source.watchers["session.jsonl"]; exists {
		t.Fatal("finished watcher was not removed")
	}
}

// A line longer than core.MaxLogEntryBytes continues in the next entry, and the
// lines around it are read once
func TestLongLineContinuesInTheNextEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	long := strings.Repeat("x", core.MaxLogEntryBytes+10)
	testutil.WriteFile(t, path, "first\n"+long+"\nafter\n")
	var got []string
	w := newFileWatcher(dirOf(t, path), path, true, true, each(func(e core.LogEntry) { got = append(got, e.Message) }), log.NewLogger())
	for range 2 {
		if err := w.checkFile(); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"first", long[:core.MaxLogEntryBytes], long[core.MaxLogEntryBytes:], "after"}
	if !slices.Equal(got, want) {
		t.Fatalf("read %d entries, want %d: first, the long line in two, after", len(got), len(want))
	}
}

// A rotated file reappears under its archive name with the same inode. Its
// replacement watcher resumes where the original stopped, so a `from = "start"`
// source does not re-emit every record the file already delivered.
func TestRotatedFileResumesInsteadOfReplaying(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "session.jsonl")
	testutil.WriteFile(t, active, "one\ntwo\n")
	info, err := os.Stat(active)
	if err != nil {
		t.Fatal(err)
	}
	inode := info.Sys().(*syscall.Stat_t).Ino

	archive := filepath.Join(dir, "session_260916_120000.jsonl")
	if err := os.Rename(active, archive); err != nil {
		t.Fatal(err)
	}

	root := dirOf(t, archive).Load()
	for name, watcher := range map[string]*fileWatcher{
		"still tailing the renamed inode": {inode: inode, position: 8},
		"already moved on from it":        {inode: 99, prevInode: inode, prevPosition: 8},
	} {
		source := &FileSource{watchers: map[string]*fileWatcher{active: watcher}}
		source.dir.Store(root)
		position, ok := source.readPosition(archive)
		if !ok || position != 8 {
			t.Errorf("%s: position = %d, ok = %v, want 8, true", name, position, ok)
		}
	}

	unrelated := &FileSource{watchers: map[string]*fileWatcher{active: {inode: 99}}}
	unrelated.dir.Store(root)
	if _, ok := unrelated.readPosition(archive); ok {
		t.Error("a file no watcher has read was treated as rotated")
	}
}

// lines are log lines stamped with day, from line first up to but not
// including last
func lines(day, first, last int) string {
	var b strings.Builder
	for i := first; i < last; i++ {
		fmt.Fprintf(&b, "Oct %d 00:00:%02d host app[1]: line %d\n", day, i%60, i)
	}
	return b.String()
}

// appendFile adds text to the file's end, as a writer would
func appendFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// each is a watcher's callback that gives fn the entries of a batch in turn
func each(fn func(core.LogEntry)) func([]core.LogEntry) {
	return func(entries []core.LogEntry) {
		for _, e := range entries {
			fn(e)
		}
	}
}

// tailFrom starts a watcher at the file's end; each call of the check it
// returns polls once and gives the messages read
func tailFrom(t *testing.T, path string) func() []string {
	t.Helper()
	var got []string
	w := newFileWatcher(dirOf(t, path), path, true, false, each(func(e core.LogEntry) { got = append(got, e.Message) }), log.NewLogger())
	if err := w.initPosition(); err != nil {
		t.Fatal(err)
	}
	return func() []string {
		t.Helper()
		got = nil
		if err := w.checkFile(); err != nil {
			t.Fatal(err)
		}
		return got
	}
}

// A line still being written is sent with its newline, whole; one left
// unterminated is sent as it is once the file has not grown for settleChecks
// checks
func TestALineBeingWrittenWaitsForItsNewline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	testutil.WriteFile(t, path, lines(14, 0, 3))
	check := tailFrom(t, path)
	appendFile(t, path, "whole\nhalf")
	if got := check(); !slices.Equal(got, []string{"whole"}) {
		t.Fatalf("read %q, want the whole line alone", got)
	}
	appendFile(t, path, " done\nlast")
	if got := check(); !slices.Equal(got, []string{"half done"}) {
		t.Fatalf("read %q, want the line once it is whole", got)
	}
	var got []string
	for range settleChecks - 1 {
		got = append(got, check()...)
	}
	if len(got) != 0 {
		t.Fatalf("read %q before the file had settled", got)
	}
	if got := check(); !slices.Equal(got, []string{"last"}) {
		t.Fatalf("read %q, want the unterminated line once the file stopped growing", got)
	}
}

// An edited file is still the file being read, however it is saved and
// wherever lines are deleted or inserted: reading resumes after the newest
// line read that it still holds, and replays nothing
func TestEditedFileResumesAfterTheLastLineRead(t *testing.T) {
	saves := map[string]func(t *testing.T, check func() []string, path, text string){
		"by rename": func(t *testing.T, _ func() []string, path, text string) {
			testutil.WriteFile(t, path+".tmp", text)
			if err := os.Rename(path+".tmp", path); err != nil {
				t.Fatal(err)
			}
		},
		"in place": func(t *testing.T, _ func() []string, path, text string) { testutil.WriteFile(t, path, text) },
		"in place, polled while empty": func(t *testing.T, check func() []string, path, text string) {
			testutil.WriteFile(t, path, "")
			if got := check(); len(got) != 0 {
				t.Fatalf("read %q from the emptied file", got)
			}
			testutil.WriteFile(t, path, text)
		},
		"in place, polled partway": func(t *testing.T, check func() []string, path, text string) {
			testutil.WriteFile(t, path, text[:len(text)/2])
			if got := check(); len(got) != 0 {
				t.Fatalf("read %q from the file half written", got)
			}
			testutil.WriteFile(t, path, text)
		},
	}
	for name, save := range saves {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "messages")
			base := lines(14, 0, 20)
			testutil.WriteFile(t, path, base)
			check := tailFrom(t, path)
			steps := []struct {
				text string
				want []string
			}{
				{base + "ssh in\n", []string{"ssh in"}},
				{base, nil}, // the line read last, deleted
				{base + "after\n", []string{"after"}},
				{lines(14, 0, 15) + lines(14, 16, 20) + "after\nmore\n", []string{"more"}}, // a line before it deleted
				{lines(14, 0, 5) + "inserted\n" + lines(14, 5, 15) + lines(14, 16, 20) + "after\nmore\nagain\n", []string{"again"}},
				{lines(14, 10, 15) + lines(14, 16, 20) + "after\nmore\nagain\nlast\n", []string{"last"}},   // the top trimmed
				{lines(14, 10, 15) + lines(14, 16, 20) + "after\nmore\nagain\nfinal\n", []string{"final"}}, // the line read last replaced
				{"final\nend\n", []string{"end"}}, // trimmed down to the line read last
			}
			for i, step := range steps {
				save(t, check, path, step.text)
				// a missing line read last holds the file for one check, until it settles
				if got := append(check(), check()...); !slices.Equal(got, step.want) {
					t.Fatalf("save %d read %q, want %q", i+1, got, step.want)
				}
			}
		})
	}
}

// A file that starts anew is a rotation: it is read from its start, after the
// entry saying so and once it settles, however it was replaced, whatever its
// size, and wherever in a line the last read ended
func TestRotatedFileIsReadFromItsStart(t *testing.T) {
	fresh := lines(15, 0, 3)
	rotations := map[string]func(t *testing.T, check func() []string, path string){
		"truncated and written again": func(t *testing.T, _ func() []string, path string) { testutil.WriteFile(t, path, fresh) },
		"renamed away and made anew": func(t *testing.T, _ func() []string, path string) {
			if err := os.Rename(path, path+".1"); err != nil {
				t.Fatal(err)
			}
			testutil.WriteFile(t, path, fresh)
		},
		"made anew past the position read": func(t *testing.T, _ func() []string, path string) {
			testutil.WriteFile(t, path, fresh+lines(15, 3, 60))
		},
		"emptied, polled, then written": func(t *testing.T, check func() []string, path string) {
			testutil.WriteFile(t, path, "")
			if got := check(); len(got) != 0 {
				t.Fatalf("read %q from the emptied file", got)
			}
			testutil.WriteFile(t, path, fresh)
		},
		// a block-buffered writer leaves a line half written: no mark, though
		// the new lines start as it does
		"after a line read half written": func(t *testing.T, check func() []string, path string) {
			appendFile(t, path, "Oct 1")
			check()
			testutil.WriteFile(t, path, fresh)
		},
		// copytruncate under a writer that does not append: it goes on at its
		// offset, past a hole of NULs, which is no entry
		"truncated under a writer at its offset": func(t *testing.T, _ func() []string, path string) {
			testutil.WriteFile(t, path, strings.Repeat("\x00", len(lines(14, 0, 20)))+fresh)
		},
	}
	for name, rotate := range rotations {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "messages")
			testutil.WriteFile(t, path, lines(14, 0, 20))
			check := tailFrom(t, path)
			rotate(t, check, path)
			got := append(check(), check()...)
			want := slices.Collect(strings.Lines(fresh))
			if len(got) < len(want)+1 || !strings.HasPrefix(got[0], "Log rotation detected (#1)") {
				t.Fatalf("read %q, want the rotation entry, then the new file from its start", got)
			}
			for i, line := range want {
				if got[i+1] != strings.TrimSuffix(line, "\n") {
					t.Fatalf("read %q, want the new file from its start", got)
				}
			}
		})
	}
}

// readTo answers only for files the watcher has read: never the inode an
// editor's save freed, and while a check holds a replaced file, the one renamed
// away, not its replacement
func TestReadToAnswersOnlyForFilesRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	inode := func(name string) uint64 {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		return inodeOf(info)
	}
	text := lines(14, 0, 20)
	testutil.WriteFile(t, path, text)
	w := newFileWatcher(dirOf(t, path), path, true, false, func([]core.LogEntry) {}, log.NewLogger())
	if err := w.initPosition(); err != nil {
		t.Fatal(err)
	}

	freed := inode(path)
	text += "edited\n"
	testutil.WriteFile(t, path+".tmp", text)
	if err := errors.Join(os.Rename(path+".tmp", path), w.checkFile()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := w.readTo(freed); ok {
		t.Error("the inode an editor's save freed is taken for an archive")
	}

	archive := path + ".1"
	if err := os.Rename(path, archive); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, path, "")
	if err := w.checkFile(); err != nil {
		t.Fatal(err)
	}
	if position, _, ok := w.readTo(inode(archive)); !ok || position != int64(len(text)) {
		t.Errorf("held: the renamed file read to %d, %v; want %d, true", position, ok, len(text))
	}
	if _, _, ok := w.readTo(inode(path)); ok {
		t.Error("held: the replacement is answered for before it is judged")
	}
	if err := w.checkFile(); err != nil {
		t.Fatal(err)
	}
	if position, _, ok := w.readTo(inode(archive)); !ok || position != int64(len(text)) {
		t.Errorf("judged: the renamed file read to %d, %v; want %d, true", position, ok, len(text))
	}
}

// A rotation shifts archives along their names (app.log to app.log.1, that to
// app.log.2): each watcher finds the file the one before it read and goes on
// from where that one got, so nothing is replayed and what it left is read
// once. An inode reused, claimed by a watcher of a deleted file, is not it.
func TestShiftedArchiveResumesWhereItWasRead(t *testing.T) {
	for name, order := range map[string][]int{"the archive's watcher first": {1, 0}, "the file's watcher first": {0, 1}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			paths := []string{filepath.Join(dir, "app.log"), filepath.Join(dir, "app.log.1"), filepath.Join(dir, "app.log.2")}
			testutil.WriteFile(t, paths[0], lines(15, 0, 20))
			testutil.WriteFile(t, paths[1], lines(14, 0, 20))
			var got []string
			source := &FileSource{watchers: map[string]*fileWatcher{}}
			source.dir.Store(dirOf(t, paths[0]).Load())
			watchers := make([]*fileWatcher, 2)
			for i := range watchers {
				w := newFileWatcher(&source.dir, paths[i], true, false, each(func(e core.LogEntry) { got = append(got, e.Message) }), log.NewLogger())
				w.others = source.othersOf(w)
				if err := w.initPosition(); err != nil {
					t.Fatal(err)
				}
				source.watchers[paths[i]], watchers[i] = w, w
			}

			appendFile(t, paths[0], "unread\n")
			for i := 1; i >= 0; i-- {
				if err := os.Rename(paths[i], paths[i+1]); err != nil {
					t.Fatal(err)
				}
			}
			testutil.WriteFile(t, paths[0], "fresh\n")
			info, err := os.Stat(paths[0])
			if err != nil {
				t.Fatal(err)
			}
			source.watchers["deleted"] = &fileWatcher{inode: inodeOf(info), position: 3, tail: []byte("ab\n")}
			source.watchers["deleted too"] = &fileWatcher{prevInode: watchers[0].inode, prevPosition: 3, prevTail: []byte("ab\n")}
			// the file a name left is read on a check more, while it may grow
			for range 3 {
				for _, i := range order {
					if err := watchers[i].checkFile(); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := []string{"Log rotation detected (#1): the file starts anew", "fresh", "unread"}
			if slices.Sort(got); !slices.Equal(got, want) {
				t.Errorf("read %q, want %q", got, want)
			}
			if position, ok := source.readPosition(paths[2]); !ok || position != int64(len(lines(14, 0, 20))) {
				t.Errorf("app.log.2 read to %d, %v; want %d, true", position, ok, len(lines(14, 0, 20)))
			}
		})
	}
}

// A rotation that renames the file loses none of it, whatever the archive is
// called: the lines written since the last check, and those the writer adds
// until it reopens the name, are read before the new file's
func TestRenamedFileIsReadToItsEndFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	testutil.WriteFile(t, path, "before\n")
	check := tailFrom(t, path)
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	write := func(f *os.File, line string) {
		if _, err := f.WriteString(line + "\n"); err != nil {
			t.Fatal(err)
		}
	}

	write(writer, "unread")
	if err := os.Rename(path, path+"-20261113"); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, path, "")
	got := check()
	write(writer, "late")
	got = append(got, check()...)
	reopened, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	write(reopened, "reopened")
	for range 3 {
		got = append(got, check()...)
	}
	if want := []string{"unread", "late", "Log rotation detected (#1): the file starts anew", "reopened"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
}

// A check reads or skips a bounded part of a file, so a sparse file's hole,
// terabytes that cost nothing to make, neither holds the watcher for hours
// nor becomes entries of NULs
func TestHoleIsWalkedABoundedPartACheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	testutil.WriteFile(t, path, "first\n")
	var got []string
	w := newFileWatcher(dirOf(t, path), path, true, true, each(func(e core.LogEntry) { got = append(got, e.Message) }), log.NewLogger())
	if err := w.checkFile(); err != nil {
		t.Fatal(err)
	}
	// copytruncate under a writer that goes on at an offset a terabyte on
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("far\n"), 1<<40); err != nil {
		t.Skipf("no sparse file here: %v", err)
	}
	f.Close()
	done := make(chan error, 1)
	go func() { // the first check holds the changed file, the second judges it
		err := w.checkFile()
		if err == nil {
			err = w.checkFile()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a check still walking the hole after 10 s")
	}
	for _, e := range got {
		if strings.Contains(e, "\x00") {
			t.Fatalf("published an entry of %d NULs", strings.Count(e, "\x00"))
		}
	}
	if w.position > int64(len("first\n"))+2*readPerCheck { // what pastHole skips and what is read
		t.Fatalf("a check went %d bytes into the hole", w.position)
	}
}

// A JSON line becomes an entry when it is an object of the envelope's keys
// alone, time, level, msg and fields, each named exactly and once; any other
// line is text.
// A time that is not RFC 3339, or is zero, gives way to the time read: a zero
// time marks an event without its entry.
func TestJSONLineIsAnEntryOnlyWhenNothingIsLost(t *testing.T) {
	w := &fileWatcher{name: "app"}
	stamp := time.Date(2026, 11, 13, 10, 0, 0, 123e6, time.UTC)
	for _, c := range []struct {
		line string
		want *core.LogEntry // nil: text
	}{
		{`{"time":"2026-11-13T10:00:00.123Z","level":"INFO","msg":"m","fields":{"a":1}}`,
			&core.LogEntry{Time: stamp, Source: "app", Level: "INFO", Message: "m", Fields: []byte(`{"a":1}`)}},
		{` {"msg":"m"}`, nil},
		{`{"msg":"m","user":"x"}`, nil},
		{`{"MSG":"m"}`, nil},
		{`{"msg":"a","msg":"b"}`, nil},
		{`{}`, nil},
		{`{"msg":"m"} {}`, nil},
		{`{"level":5,"msg":"m"}`, nil},
		{`{"msg":"m","time":"yesterday"}`, &core.LogEntry{Source: "app", Message: "m"}},
		{`{"msg":"m","time":"0001-01-01T00:00:00Z"}`, &core.LogEntry{Source: "app", Message: "m"}},
		{`{"m\u0073g":"m","fields":[1, 2]}`, &core.LogEntry{Source: "app", Message: "m", Fields: []byte(`[1, 2]`)}},
	} {
		got, ok := w.parseJSON(c.line)
		switch {
		case c.want == nil && ok:
			t.Errorf("%s: an entry, want text", c.line)
		case c.want == nil:
		case !ok:
			t.Errorf("%s: text, want an entry", c.line)
		case c.want.Time.IsZero() && time.Since(got.Time) > time.Minute, !c.want.Time.IsZero() && !got.Time.Equal(c.want.Time),
			got.Source != c.want.Source || got.Level != c.want.Level || got.Message != c.want.Message || string(got.Fields) != string(c.want.Fields):
			t.Errorf("%s:\n got %+v\nwant %+v", c.line, got, *c.want)
		}
	}
}

// The envelope's keys are read by hand before any decode, so decoding the
// whole line into a map, as parseJSON did, is the reference: the same lines
// become the same entries, but for a key named twice, which now makes text
func FuzzJSONLineReadsAsTheMapDecodeDid(f *testing.F) {
	for _, line := range []string{
		`{"time":"2026-11-13T10:00:00.123Z","level":"INFO","msg":"m","fields":{"a":[1,{"b":"}"}]}}`,
		`{"level":"info","ts":1731492000.123,"caller":"main.go:42","msg":"m"}`,
		`{"msg":"a\"b\\","fields":null}`, `{"fields":1}`, `{"fields":[]}`, `{"level":null}`, `{"time":{"a":1}}`,
		`{"m\u0073g":"x"}`, `{"msg":"x"}  `, `{"msg":"x"} {}`, `{"msg":"\ud800"}`, "{\"msg\":\"\xff\"}",
		`{"fields":1e999}`, `{"msg":"a","msg":"b"}`, `{ "msg" : "x" , "level" : "W" }`, `{"msg":}`, `{"msg"`,
		// strings taken as written, or decoded for an escape, a control byte or invalid UTF-8
		`{"msg":"café","level":"é"}`, "{\"msg\":\"a\tb\"}", `{"time":"2026-11-13T10:00:00Z","msg":"caf\u00e9"}`,
		"{\"level\":\"\xc3\"}", `{"msg":"m","fields":{"a":01}}`, `{"msg":"m","fields":{"a":1}}x`, `{"time":5,"msg":"m"}`,
	} {
		f.Add(line)
	}
	w := &fileWatcher{name: "app"}
	f.Fuzz(func(t *testing.T, line string) {
		got, ok := w.parseJSON(line)
		want, wantOK := mapEnvelope(line)
		wantOK = wantOK && !repeatsAKey(line)
		switch {
		case ok != wantOK:
			t.Fatalf("%q: an entry %v, by the map decode %v", line, ok, wantOK)
		case !ok:
		case got.Level != want.Level || got.Message != want.Message || string(got.Fields) != string(want.Fields),
			!want.Time.IsZero() && !got.Time.Equal(want.Time), want.Time.IsZero() && time.Since(got.Time) > time.Minute:
			t.Fatalf("%q:\n got %+v\nwant %+v", line, got, want)
		}
	})
}

// mapEnvelope is parseJSON as it decoded the whole line into a map, but for
// the time read, which it leaves zero
func mapEnvelope(line string) (core.LogEntry, bool) {
	if len(line) == 0 || line[0] != '{' {
		return core.LogEntry{}, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &obj); err != nil || len(obj) == 0 {
		return core.LogEntry{}, false
	}
	var entry core.LogEntry
	for key, val := range obj {
		var err error
		switch key {
		case "time":
			var ts string
			if json.Unmarshal(val, &ts) == nil {
				if t, terr := time.Parse(time.RFC3339Nano, ts); terr == nil && !t.IsZero() {
					entry.Time = t
				}
			}
		case "level":
			err = json.Unmarshal(val, &entry.Level)
		case "msg":
			err = json.Unmarshal(val, &entry.Message)
		case "fields":
			entry.Fields = val
		default:
			return core.LogEntry{}, false
		}
		if err != nil {
			return core.LogEntry{}, false
		}
	}
	return entry, true
}

// repeatsAKey reports whether a JSON object names a top-level key twice
func repeatsAKey(line string) bool {
	dec := json.NewDecoder(strings.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		key, isKey := tok.(string)
		if err != nil || !isKey || seen[key] {
			return err == nil && isKey
		}
		seen[key] = true
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return false
		}
	}
	return false
}

// A scan keeps the watchers of the files it lists, in whatever order the
// directory gives them, and stops those of a file gone or no longer a file
func TestAScanStopsOnlyTheWatchersOfFilesItNoLongerLists(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"m.log", "z.log", "a.log", "q.log", "gone.log", "dir.log"} {
		testutil.WriteFile(t, filepath.Join(dir, name), "")
	}
	source := &FileSource{config: &config.FileSourceOptions{Directory: dir, Pattern: "*.log"}, match: regexp.MustCompile(globToRegex("*.log")),
		watchers: map[string]*fileWatcher{}, ownSkipped: map[string]bool{}, logger: log.NewLogger()}
	source.ctx, source.cancel = context.WithCancel(t.Context())
	defer source.wg.Wait()
	defer source.cancel()
	source.checkTargets()
	source.mu.RLock()
	before := maps.Clone(source.watchers)
	source.mu.RUnlock()
	if err := errors.Join(os.Remove(filepath.Join(dir, "gone.log")), os.Remove(filepath.Join(dir, "dir.log")), os.Mkdir(filepath.Join(dir, "dir.log"), 0o700)); err != nil {
		t.Fatal(err)
	}
	source.checkTargets()
	source.mu.RLock()
	defer source.mu.RUnlock()
	for name, kept := range map[string]bool{"m.log": true, "z.log": true, "a.log": true, "q.log": true, "gone.log": false, "dir.log": false} {
		path := filepath.Join(dir, name)
		if w, ok := source.watchers[path]; ok != kept || kept && w != before[path] {
			t.Errorf("%s: watcher %p, before %p, want kept %v", name, w, before[path], kept)
		}
	}
}

// The source's poll wakes a watcher whose file changed, or that has not read
// it to its end yet, and leaves one whose file is as its last check left it
func TestPollWakesOnlyAWatcherWhoseFileChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	testutil.WriteFile(t, path, "first\n")
	w := newFileWatcher(dirOf(t, path), path, true, true, func([]core.LogEntry) {}, log.NewLogger())
	woken := func() bool {
		w.poke()
		select {
		case <-w.wake:
			return true
		default:
			return false
		}
	}
	if !woken() {
		t.Fatal("a watcher that has not checked its file was left asleep")
	}
	for range 2 { // the first reads the file, the second finds it read
		if err := w.checkFile(); err != nil {
			t.Fatal(err)
		}
	}
	if woken() {
		t.Fatal("woken for a file read to its end and unchanged")
	}
	appendFile(t, path, "second\n")
	if !woken() {
		t.Fatal("not woken for a file that grew")
	}
}
