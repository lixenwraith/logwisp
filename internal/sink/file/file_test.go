package file

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"

	"github.com/lixenwraith/log"
)

func newSink(t *testing.T, dir string, options map[string]any) *FileSink {
	t.Helper()
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	options["directory"], options["name"] = dir, "out"
	created, err := NewFileSinkPlugin("out", options, log.NewLogger(), session.NewProxy(manager, "out"))
	if err != nil {
		t.Fatal(err)
	}
	return created.(*FileSink)
}

// Entries queued behind one another reach the file whole and in order, those
// past a batch's bound too: the writer keeps each batch it is handed while
// the sink builds the next.
func TestQueuedEntriesReachTheFileWholeAndInOrder(t *testing.T) {
	const n = 5000
	dir := t.TempDir()
	fs := newSink(t, dir, map[string]any{"buffer_size": int64(n)})
	var want []byte
	for i := range n {
		pad := i % 300
		if i%997 == 0 {
			pad = core.SinkWriteBatchBytes + 100
		}
		payload := fmt.Appendf(nil, "line %d %s\n", i, strings.Repeat("x", pad))
		want = append(want, payload...)
		fs.Input().Put(nil, core.TransportEvent{Payload: payload})
	}
	// Queued before Start, so the first write finds them all behind it
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs.Stop()
	got, err := os.ReadFile(filepath.Join(dir, "out.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		at := 0
		for at < min(len(got), len(want)) && got[at] == want[at] {
			at++
		}
		line := bytes.Count(want[:at], []byte{'\n'})
		t.Fatalf("file differs from the entries at byte %d (line %d); %d bytes, want %d", at, line, len(got), len(want))
	}
	if processed := fs.GetStats().TotalProcessed; processed != n {
		t.Fatalf("counted %d entries processed, want %d", processed, n)
	}
}

// A record the writer loses is counted: here a disk that never has the space
// kept free refuses every one, and each batch of the queued entries is a record.
func TestRecordsTheWriterLosesAreCounted(t *testing.T) {
	const n, size = 1000, 100
	dir := t.TempDir()
	fs := newSink(t, dir, map[string]any{"buffer_size": int64(n), "min_disk_free_mb": int64(1) << 40})
	for range n {
		fs.Input().Put(nil, core.TransportEvent{Payload: append(bytes.Repeat([]byte{'x'}, size-1), '\n')})
	}
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs.Stop()
	records := uint64(n / (core.SinkWriteBatchBytes / size))
	if dropped, _ := fs.GetStats().Details["dropped_records"].(uint64); dropped < records {
		t.Fatalf("counted %d records dropped, want at least the %d handed to a full disk", dropped, records)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "out.log")); len(got) > 0 {
		t.Fatalf("a full disk took %d bytes", len(got))
	}
}

// An entry whose source asks is delivered once the file has it, not before. One
// the disk refuses is held, those after it behind it, and written once there is
// room; a peer that waits is told at once, and what Stop finds held is lost.
func TestAnEntryIsDeliveredOnceTheFileHasIt(t *testing.T) {
	const nowhere = "1000000000000000" // no disk has that much free
	dir := t.TempDir()
	fs := newSink(t, dir, map[string]any{})
	type answer struct {
		name             string
		delivered, there bool // whether the file had it by then
	}
	answers := make(chan answer, 10)
	put := func(urgent bool, name string) {
		r := core.NewReceipt(new(core.Run), 1, func(delivered bool) {
			data, _ := os.ReadFile(filepath.Join(dir, "out.log"))
			answers <- answer{name, delivered, bytes.Contains(data, []byte(name+"\n"))}
		})
		if urgent {
			r.Until = time.Now().Add(time.Minute)
		}
		fs.Input().Put(nil, core.TransportEvent{Payload: []byte(name + "\n"), Entry: core.LogEntry{Receipt: r}})
	}
	want := func(name string, delivered bool) {
		t.Helper()
		select {
		case got := <-answers:
			if got != (answer{name, delivered, delivered}) {
				t.Fatalf("answered %+v, want %s %v", got, name, delivered)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer for %s", name)
		}
	}
	free := func(kb string) {
		t.Helper()
		if err := fs.writer.ApplyConfigString("min_disk_free_kb="+kb, "disk_check_interval_ms=100", "enable_adaptive_interval=false"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond) // the writer looks again
	}
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs.Input().Put(nil, core.TransportEvent{Payload: []byte("unasked\n")})
	put(false, "a")
	want("a", true)
	free(nowhere)
	put(false, "b")
	put(true, "peer1")
	put(false, "c")
	time.Sleep(2 * retryInterval)
	free("0")
	got := []answer{<-answers, <-answers, <-answers} // peer1 at once where it came with b, else past it
	slices.SortFunc(got, func(a, b answer) int { return strings.Compare(a.name, b.name) })
	if got[0] != (answer{"b", true, true}) || got[1] != (answer{"c", true, true}) || got[2].delivered != got[2].there {
		t.Fatalf("held, and a peer behind it: answered %+v", got)
	}
	free(nowhere)
	put(true, "peer2")
	want("peer2", false)
	put(false, "cut")
	time.Sleep(retryInterval / 2)
	fs.Stop()
	want("cut", false)
	data, _ := os.ReadFile(filepath.Join(dir, "out.log"))
	if text := strings.Replace(string(data), "peer1\n", "", 1); text != "unasked\na\nb\nc\n" {
		t.Fatalf("the file holds %q", data)
	}
}

// A sink that waits has each entry in the file before the next, asked after or
// not: one the disk refuses is held, not handed to the writer to drop, and
// written once there is room. The pipeline waits at its full queue meanwhile,
// for wait_timeout_ms: then the queue drops, until the disk takes a write.
func TestASinkThatWaitsHoldsWhatTheDiskRefuses(t *testing.T) {
	dir := t.TempDir()
	fs := newSink(t, dir, map[string]any{"on_full": "wait", "wait_timeout_ms": int64(400), "buffer_size": int64(1), "min_disk_free_mb": int64(1) << 40})
	if !slices.Contains(fs.Capabilities(), core.CapBackpressure) {
		t.Fatal("a sink that waits does not have the pipeline wait")
	}
	event := func(name string) core.TransportEvent { return core.TransportEvent{Payload: []byte(name + "\n")} }
	fs.Input().Put(nil, event("a"))
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer fs.Stop()
	for fs.Input().Len() > 0 { // the sink holds a, refused
		time.Sleep(time.Millisecond)
	}
	fs.Input().Put(nil, event("b"))
	start := time.Now()
	if fs.Input().PutBy(nil, start.Add(100*time.Millisecond), event("c")) || time.Since(start) < 100*time.Millisecond {
		t.Fatalf("a full queue of a sink that waits: back after %v, not waited for", time.Since(start))
	}
	time.Sleep(400*time.Millisecond + 2*retryInterval)
	start = time.Now()
	if fs.Input().Put(nil, event("c")) || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("a disk that refused past wait_timeout_ms: the pipeline still waited %v", time.Since(start))
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "out.log")); len(data) > 0 || fs.writer.Dropped() != 0 {
		t.Fatalf("a disk without room: the file holds %q, %d records dropped", data, fs.writer.Dropped())
	}
	if err := fs.writer.ApplyConfigString("min_disk_free_kb=0"); err != nil {
		t.Fatal(err)
	}
	holds := func(want string) {
		t.Helper()
		var data []byte
		for deadline := time.Now().Add(5 * time.Second); string(data) != want && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			data, _ = os.ReadFile(filepath.Join(dir, "out.log"))
		}
		if string(data) != want {
			t.Fatalf("once there is room the file holds %q, want %q", data, want)
		}
	}
	holds("a\nb\n")
	if !fs.Input().Put(nil, event("d")) {
		t.Fatal("a disk that writes again: the sink is not waited for")
	}
	holds("a\nb\nd\n")
}

// The sink is built, and starts, only where config.LogDir finds the directory
// safe: a planted link is never opened, whether it was there when lw --check
// or a reload built the sink or came before the start
func TestUnsafeLogFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	fs := newSink(t, dir, map[string]any{})
	if err := os.Symlink(target, filepath.Join(dir, "out.log")); err != nil {
		t.Fatal(err)
	}
	if err := fs.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("started through a planted link: %v", err)
	}
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	_, err := NewFileSinkPlugin("out", map[string]any{"directory": dir, "name": "out"}, log.NewLogger(), session.NewProxy(manager, "out"))
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("built over a planted link: %v", err)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the link's target was created")
	}
}

// Every setting the writer refuses reads on the sink's one line, which the
// pipeline and lw's log then carry whole
func TestSettingsTheWriterRefusesReadOnOneLine(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	_, err := NewFileSinkPlugin("out", map[string]any{"directory": t.TempDir(), "name": "a/b", "retention_hours": 1e300},
		log.NewLogger(), session.NewProxy(manager, "out"))
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "name must") || !strings.Contains(err.Error(), "; log: retention_period_hrs") {
		t.Fatalf("a name and a retention the writer refuses: %v", err)
	}
}

// A rotation that fails ends nothing: its entry is counted as dropped and lw's
// log says why, and the sink writes on once the file can be made
func TestAFailedRotationIsLoggedAndTheSinkWritesOn(t *testing.T) {
	var lw bytes.Buffer
	logger := log.NewLogger()
	logger.SetConsoleWriter(&lw)
	if err := logger.ApplyConfigString("level=warn", "format=txt"); err != nil || logger.Start() != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Shutdown() })
	dir := filepath.Join(t.TempDir(), "d")
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewFileSinkPlugin("out", map[string]any{"directory": dir, "name": "out", "max_size_mb": int64(1), "max_total_size_mb": int64(1)},
		logger, session.NewProxy(manager, "out"))
	if err != nil {
		t.Fatal(err)
	}
	fs := created.(*FileSink)
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fs.Stop)
	large := bytes.Repeat([]byte("x"), 600_000)
	write := func(payload []byte) { // and wait until the writer has taken it
		n := fs.totalProcessed.Load()
		fs.Input().Put(nil, core.TransportEvent{Payload: append(payload, '\n')})
		for fs.totalProcessed.Load() == n {
			time.Sleep(time.Millisecond)
		}
		fs.writer.Flush(time.Second) // fails while there is no file
	}
	write(large)
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	write(large) // over max_size_mb, and no directory to rotate in
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond) // past the writer's next try
	write([]byte("after"))
	data, err := os.ReadFile(filepath.Join(dir, "out.log"))
	if err != nil || !bytes.Contains(data, []byte("after")) {
		t.Fatalf("the entry after the failed rotation is not in the file: %v", err)
	}
	logger.Flush(time.Second)
	if n := fs.writer.Dropped(); n != 1 || strings.Count(lw.String(), "File sink's writer failed") != 1 {
		t.Fatalf("%d dropped, want 1; lw's log:\n%s", n, lw.String())
	}
}

// The limits count and delete the sink's own files alone: another program's
// .log file in the directory, older and over max_total_size_mb, stays
func TestTheLimitsDeleteOnlyTheSinksOwnFiles(t *testing.T) {
	dir := t.TempDir()
	other, rotated := filepath.Join(dir, "app.log"), filepath.Join(dir, "out_260101_000000.log")
	for _, p := range []string{other, rotated} {
		if err := os.WriteFile(p, bytes.Repeat([]byte("x\n"), 1<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	fs := newSink(t, dir, map[string]any{"max_size_mb": int64(1), "max_total_size_mb": int64(1)})
	if err := fs.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fs.Stop()
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another program's file: %v", err)
	}
	if _, err := os.Stat(rotated); err == nil {
		t.Fatal("the sink's own rotated file, over the limit, was kept")
	}
}
