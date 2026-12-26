package file

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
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

// The watcher of a deleted file ends once what it holds is read
func TestStoppedWatcherReturnsNormally(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.jsonl")
	testutil.WriteFile(t, path, "last\n")
	var got []string
	watcher := newFileWatcher(dirOf(t, path), path, true, true, each(func(e core.LogEntry) { got = append(got, e.Message) }), log.NewLogger())
	if err := errors.Join(watcher.initPosition(), os.Remove(path)); err != nil {
		t.Fatal(err)
	}
	watcher.stop()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := watcher.watch(ctx); err != nil || !slices.Equal(got, []string{"last"}) {
		t.Fatalf("stopped watcher returned %v having read %q", err, got)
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

// follower makes a watcher of source's, as it does, whose messages go to got; it
// reads a file it finds from its start
func follower(source *FileSource, path string, got *[]string) *fileWatcher {
	w := newFileWatcher(&source.dir, path, true, true, each(func(e core.LogEntry) { *got = append(*got, e.Message) }), log.NewLogger())
	w.readers, w.awaited = &source.readers, source.awaited
	source.watchers[path] = w
	return w
}

// A rotated file reappears under its archive name with the same inode: its
// watcher there waits until the one reading it lets it go, then goes on where
// that one got, so a `from = "start"` source replays nothing. A file no watcher
// has read, or one with the inode a deleted file freed, is read from its start.
func TestRotatedFileResumesInsteadOfReplaying(t *testing.T) {
	dir := t.TempDir()
	active, archive := filepath.Join(dir, "session.jsonl"), filepath.Join(dir, "session_260916_120000.jsonl")
	testutil.WriteFile(t, active, "one\ntwo\n")
	var got []string
	source := &FileSource{watchers: map[string]*fileWatcher{}}
	source.dir.Store(dirOf(t, active).Load())
	first, second := follower(source, active, &got), follower(source, archive, &got)
	if err := first.checkFile(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(active, archive); err != nil {
		t.Fatal(err)
	}
	if err := second.initPosition(); !errors.Is(err, errBusy) {
		t.Fatalf("the archive while its first watcher has it: %v, want %v", err, errBusy)
	}
	testutil.WriteFile(t, active, "three\n")
	if err := errors.Join(first.checkFile(), first.checkFile(), second.initPosition(), second.checkFile()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"one", "two", "Log rotation detected (#1): the file starts anew", "three"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
	if second.position != 8 {
		t.Errorf("the archive's watcher starts at %d, want 8", second.position)
	}

	second.letGo("")
	testutil.WriteFile(t, archive, "another file\n") // the same inode
	got = nil
	third := follower(source, archive, &got)
	if err := errors.Join(third.initPosition(), third.checkFile()); err != nil || !slices.Equal(got, []string{"another file"}) {
		t.Errorf("a file with a freed inode: read %q, %v", got, err)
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

// A rotation shifts archives along their names (app.log to app.log.1, that to
// app.log.2): each watcher finds the file the one before it read and goes on
// from where that one got, so nothing is replayed and what it left is read
// once, before what is newer.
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
				watchers[i] = follower(source, paths[i], &got)
				watchers[i].position = -1
				if err := watchers[i].initPosition(); err != nil {
					t.Fatal(err)
				}
			}

			appendFile(t, paths[0], "unread\n")
			for i := 1; i >= 0; i-- {
				if err := os.Rename(paths[i], paths[i+1]); err != nil {
					t.Fatal(err)
				}
			}
			testutil.WriteFile(t, paths[0], "fresh\n")
			// the file a name left is read on a check more, while it may grow
			for range 4 {
				for _, i := range order {
					if err := watchers[i].checkFile(); err != nil && !errors.Is(err, errBusy) {
						t.Fatal(err)
					}
				}
			}
			want := []string{"unread", "Log rotation detected (#1): the file starts anew", "fresh"}
			if !slices.Equal(got, want) {
				t.Errorf("read %q, want %q", got, want)
			}
			last := follower(source, paths[2], &got)
			if err := last.initPosition(); err != nil || last.position != int64(len(lines(14, 0, 20))) {
				t.Errorf("app.log.2 read to %d, %v; want %d", last.position, err, len(lines(14, 0, 20)))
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
	following := func() int {
		source.mu.RLock()
		defer source.mu.RUnlock()
		return len(source.watchers)
	}
	for deadline := time.Now().Add(5 * time.Second); following() > 4 && time.Now().Before(deadline); { // each ends once its file is read
		time.Sleep(time.Millisecond)
	}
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

// reader stands for the pipeline behind a source with a position_file: it takes
// the entries and settles their receipts when told to
type reader struct {
	t       *testing.T
	src     *FileSource
	queue   *core.Queue[core.LogEntry]
	pending []core.LogEntry // taken and not settled
	got     []string        // delivered: settled so
}

func newReader(t *testing.T, manager *session.Manager, options map[string]any) *reader {
	t.Helper()
	created, err := NewFileSourcePlugin("file", options, log.NewLogger(), session.NewProxy(manager, "file"))
	if err != nil {
		t.Fatal(err)
	}
	r := &reader{t: t, src: created.(*FileSource)}
	r.queue = r.src.Subscribe()
	if err := r.src.Start(); err != nil {
		t.Fatal(err)
	}
	return r
}

// take takes what is queued
func (r *reader) take() { r.pending, _ = r.queue.Take(r.pending, 0) }

// deliver settles the first n entries taken as delivered
func (r *reader) deliver(n int) {
	for _, e := range r.pending[:min(n, len(r.pending))] {
		if e.Receipt != nil { // else it says that a file starts anew
			r.got = append(r.got, e.Message)
			e.Receipt.Settle(1, true)
		}
	}
	r.pending = r.pending[min(n, len(r.pending)):]
}

// stop stops the source as a pipeline does: what it has not delivered is lost.
// Killed, it saves nothing more: the file is as it was, unlocked.
func (r *reader) stop(killed bool) {
	r.src.Stop()
	if killed {
		r.src.places.file.Close()
		return
	}
	r.take()
	for _, e := range r.pending {
		e.Receipt.Settle(1, false)
	}
	r.src.Keep()
}

// want waits for the entries to come, settles them as delivered, and says where
// they are not those wanted, each file's, by its letter, in their order
func (r *reader) want(messages ...string) {
	r.t.Helper()
	r.got = r.got[:0]
	for deadline := time.Now().Add(5 * time.Second); len(r.got) < len(messages) && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.take()
		r.deliver(len(r.pending))
	}
	slices.SortStableFunc(r.got, func(a, b string) int { return cmp.Compare(a[0], b[0]) })
	if !slices.Equal(r.got, messages) {
		r.t.Fatalf("delivered %q, want %q", r.got, messages)
	}
}

// With a position_file from is for the files of the first start alone. The next
// goes on where each was delivered to, whatever wrote or replaced it meanwhile,
// and reads a file it did not have from its start; so does one with another
// pattern a file it had, and finds the others as a first start does. The places
// are not written while nothing moves, and their own file is not followed.
func TestAKeptPlaceIsGoneOnFrom(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "places")
	at := func(name string) string { return filepath.Join(dir, name) }
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	options := map[string]any{"directory": dir, "pattern": "*", "raw": true, "position_file": state, "check_interval_ms": int64(10)}
	testutil.WriteFile(t, at("a"), "a1\n")
	r := newReader(t, manager, options)
	for data := []byte(nil); !bytes.Contains(data, []byte(`"offset":3`)); time.Sleep(time.Millisecond) {
		data, _ = os.ReadFile(state) // the place it starts from
	}
	appendFile(t, at("a"), "a2\n")
	r.want("a2")
	time.Sleep(250 * time.Millisecond) // saved
	before, _ := os.Stat(state)
	time.Sleep(250 * time.Millisecond)
	if now, _ := os.Stat(state); !now.ModTime().Equal(before.ModTime()) || now.Mode().Perm() != 0o600 {
		t.Fatalf("the places were written while nothing moved, or are %v", now.Mode())
	}
	r.stop(false)

	appendFile(t, at("a"), "a3\n")
	testutil.WriteFile(t, at("b"), "b1\n")
	r = newReader(t, manager, options)
	r.want("a3", "b1")
	r.stop(false)

	// Another file under the name, longer than the place, and no file under the other
	os.Remove(at("a"))
	testutil.WriteFile(t, at("a"), "x1\nx2\nx3\nx4\n")
	os.Remove(at("b"))
	r = newReader(t, manager, options)
	r.want("x1", "x2", "x3", "x4")
	r.stop(false)

	options["pattern"] = "?"
	appendFile(t, at("a"), "x5\n")
	testutil.WriteFile(t, at("c"), "c1\n")
	r = newReader(t, manager, options)
	r.want("x5")
	time.Sleep(150 * time.Millisecond)
	appendFile(t, at("c"), "c2\n")
	r.want("c2")
	r.stop(false)
}

// Where the file that a place is in was deleted, or compressed, while lw was down,
// what came after it is read all the same, by its archives' names and times, and
// nothing that is none of them
func TestWhatCameAfterAFileThatIsGoneIsRead(t *testing.T) {
	for _, archive := range []func(n int) string{
		func(n int) string { return fmt.Sprint("a.log.", n) },
		func(n int) string { return fmt.Sprintf("a_26122%d_120000.log", 9-n) },
	} {
		dir := t.TempDir()
		at := func(name string) string { return filepath.Join(dir, name) }
		manager := session.NewManager(time.Hour)
		t.Cleanup(manager.Stop)
		options := map[string]any{"directory": dir, "pattern": "a.log", "raw": true, "position_file": filepath.Join(t.TempDir(), "places"), "from": "start"}
		testutil.WriteFile(t, at("a.log"), "a1\n")
		r := newReader(t, manager, options)
		r.want("a1")
		r.stop(false)
		appendFile(t, at("a.log"), "lost\n")
		start := time.Now()
		for n, name := range []string{archive(3), archive(2), archive(1), archive(3) + ".gz", "a-1.log", "ab.log", "a.log"} {
			text := fmt.Sprintf("a%d\n", n+1)
			if n > 2 && name != "a.log" {
				text = "none of them\n"
			}
			os.Remove(at(name))
			testutil.WriteFile(t, at(name), text)
			os.Chtimes(at(name), time.Time{}, start.Add(time.Duration(n)*time.Second))
		}
		os.Remove(at(archive(3))) // compressed
		r = newReader(t, manager, options)
		r.want("a2", "a3", "a7")
		r.stop(false)
	}
}

// The file of places is one source's at a time, and one that holds something else
// is left as it is
func TestThePlacesAreOneSourcesAlone(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(t.TempDir(), "places")
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	options := map[string]any{"directory": dir, "position_file": state}
	r := newReader(t, manager, options)
	start := func() error {
		created, err := NewFileSourcePlugin("other", options, log.NewLogger(), session.NewProxy(manager, "other"))
		if err != nil {
			t.Fatal(err)
		}
		defer created.Stop()
		return created.Start()
	}
	if err := start(); err == nil || !strings.Contains(err.Error(), "another source, keeps its places there") {
		t.Fatalf("a second source on the same places: %v", err)
	}
	r.stop(false)
	testutil.WriteFile(t, state, "a line of some log\n")
	if err := start(); err == nil || !strings.Contains(err.Error(), "holds no places of a file source") {
		t.Fatalf("a file of something else: %v", err)
	}
	if data, _ := os.ReadFile(state); string(data) != "a line of some log\n" {
		t.Fatalf("it holds %q now", data)
	}
	testutil.WriteFile(t, state, strings.Repeat("\x00", 5000))
	if err := start(); err != nil {
		t.Fatalf("one that a power cut left empty: %v", err)
	}
}

// A start loses no place it found, however slow its first scan: a save during it
// leaves on disk those of the names it has not come to yet
func TestAStartLeavesEveryPlaceOnDisk(t *testing.T) {
	const files = 300
	dir, state := t.TempDir(), filepath.Join(t.TempDir(), "places")
	for i := range files {
		testutil.WriteFile(t, filepath.Join(dir, fmt.Sprintf("f%03d", i)), "x\n")
	}
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	options := map[string]any{"directory": dir, "position_file": state}
	followed := func(r *reader) int64 { return r.src.GetStats().Details["active_watchers"].(int64) }
	r := newReader(t, manager, options)
	for followed(r) < files {
		time.Sleep(time.Millisecond)
	}
	r.stop(false)
	r = newReader(t, manager, options)
	for followed(r) < files {
		r.src.save()
	}
	r.stop(true)
	if data, _ := os.ReadFile(state); bytes.Count(data, []byte(`"offset":2`)) != files {
		t.Fatalf("%d of %d places are left", bytes.Count(data, []byte(`"offset":2`)), files)
	}
}

// The names of a file's archives are told by one of them, whatever makes them:
// by it another is known, and which of two a count makes the newer
func TestArchivesAreToldByOneOfThem(t *testing.T) {
	for _, c := range []struct {
		archive     string
		counted     bool
		like, other []string
	}{
		{"app.log.1", true, []string{"app.log.2", "app.log.10"}, []string{"app.log", "app.log.1.gz", "app.log.bak", "app.log.20261226"}},
		{"app.1.log", true, []string{"app.2.log"}, []string{"app.log", "app.x1.log", "app1.2.logs"}},
		{"app.log-20261226", false, []string{"app.log-20261227", "app.log-20261227.1"}, []string{"app.log-1", "app.log-20261227.gz"}},
		{"app_261226_120000_000000001.log", false, []string{"app_261227_000000_999999999.log", "app_261227_000000_999999999_2.log"}, []string{"app_err_261227_000000_1.log", "app_2.log"}},
		{"app-2026-12-26T12-00-00.000.log", false, []string{"app-2026-12-27T01-02-03.004.log"}, []string{"app-debug.log"}},
		{"app.log.old", false, nil, []string{"app.log.old", "app.log.older"}},
	} {
		like, counted := archivesLike("app.log", c.archive)
		if counted != c.counted || (like == nil) != (c.like == nil) {
			t.Errorf("%s: %v, counted %v", c.archive, like, counted)
			continue
		}
		for _, name := range append(c.like, c.other...) {
			if want := slices.Contains(c.like, name); like != nil && like.MatchString(name) != want {
				t.Errorf("%s by %s: %v, want %v (%v)", name, c.archive, !want, want, like)
			}
		}
	}
}

var seeds = flag.Uint64("seeds", 16, "seeds TestEveryLineIsDeliveredInOrder runs")

// A source with a position_file sends every line until it is delivered, across
// stops, kills, stalls and any number of rotations between: what a run lost, or
// had not saved, comes again, and passing over the lines seen leaves all of them
// in their order. A run repeats none of its own, and one after a clean stop only
// what was not delivered, by whole batches.
func TestEveryLineIsDeliveredInOrder(t *testing.T) {
	for seed := range *seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(seed, 1))
			dir, state := t.TempDir(), filepath.Join(t.TempDir(), "app.places")
			path := filepath.Join(dir, "app.log")
			pattern := []string{"app.log", "app*"}[seed%2]
			numbered := seed/2%2 == 0 // archives shift along .1, .2, ..., else each has a stamp
			copies := seed/4%2 == 0   // copytruncate
			manager := session.NewManager(time.Hour)
			t.Cleanup(manager.Stop)
			options := map[string]any{"directory": dir, "pattern": pattern, "raw": true, "position_file": state, "check_interval_ms": int64(10)}
			testutil.WriteFile(t, path, "before the first start\n")
			written, archives := 0, 0
			write := func(n int) {
				var b strings.Builder
				for range n {
					written++
					fmt.Fprintf(&b, "line %06d %s\n", written, strings.Repeat("x", rng.IntN(40)))
				}
				f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				f.WriteString(b.String())
			}
			rotate := func() {
				archives++
				to := fmt.Sprintf("%s_261226_%06d.log", strings.TrimSuffix(path, ".log"), archives)
				if numbered {
					to = path + ".1"
					for i := archives; i >= 1; i-- {
						os.Rename(fmt.Sprintf("%s.%d", path, i), fmt.Sprintf("%s.%d", path, i+1))
					}
				}
				if copies { // at times slowly: half of the copy, the rest, then the cut
					data, _ := os.ReadFile(path)
					pause := time.Duration(max(0, rng.IntN(80)-40)) * time.Millisecond
					testutil.WriteFile(t, to, string(data[:len(data)/2]))
					time.Sleep(pause)
					appendFile(t, to, string(data[len(data)/2:]))
					time.Sleep(pause)
					os.Truncate(path, 0)
				} else {
					os.Rename(path, to)
				}
				time.Sleep(5 * time.Millisecond) // past a file time's step
			}
			r := newReader(t, manager, options)
			for r.src.GetStats().Details["active_watchers"].(int64) == 0 {
				time.Sleep(time.Millisecond)
			}
			type run struct {
				got    []string
				killed bool // at its end
			}
			var runs []run
			for range 60 {
				switch k := rng.IntN(20); {
				case k < 9:
					write(1 + rng.IntN(50))
				case k < 12:
					rotate()
					write(1 + rng.IntN(5))
				case k < 18:
					r.take()
					r.deliver(rng.IntN(1 + 2*len(r.pending)))
				default:
					r.stop(k == 19)
					runs = append(runs, run{r.got, k == 19})
					for range rng.IntN(4) {
						write(rng.IntN(30))
						rotate()
						write(1 + rng.IntN(5))
					}
					r = newReader(t, manager, options)
				}
				time.Sleep(time.Duration(rng.IntN(30)) * time.Millisecond)
			}
			last := fmt.Sprintf("line %06d ", written)
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
				r.take()
				r.deliver(len(r.pending))
				if slices.ContainsFunc(r.got, func(line string) bool { return strings.HasPrefix(line, last) }) {
					break
				}
			}
			r.stop(false)
			next, back := 1, 1 // the line that must come next at most, and at least
			for i, run := range append(runs, run{got: r.got}) {
				for j, line := range run.got {
					var n int
					if _, err := fmt.Sscanf(line, "line %d ", &n); err != nil {
						t.Fatalf("pattern %s, numbered %v, copies %v: delivered %q", pattern, numbered, copies, line)
					}
					if n > next || n < back {
						t.Fatalf("pattern %s, numbered %v, copies %v: line %d of %d came as number %d of run %d, for one from %d to %d", pattern, numbered, copies, n, written, j, i, back, next)
					}
					next, back = max(next, n+1), n+1 // a run repeats nothing of its own
				}
				if back = max(1, back-core.BatchEntries); run.killed {
					back = 1 // what was delivered since the last save too
				}
			}
			if next <= written {
				t.Fatalf("pattern %s, numbered %v, copies %v: line %d of %d never came", pattern, numbered, copies, next, written)
			}
		})
	}
}
