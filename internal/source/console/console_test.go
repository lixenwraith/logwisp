package console

import (
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lixenwraith/log"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"
)

// A console source stopped before it started closes its queues, which only
// its read loop does otherwise, so the run loop of a pipeline that another
// source failed to start ends
func TestASourceStoppedBeforeItStartedClosesItsQueues(t *testing.T) {
	m := session.NewManager(time.Minute)
	defer m.Stop()
	src, err := NewConsoleSourcePlugin("console", map[string]any{}, log.NewLogger(), session.NewProxy(m, "console"))
	if err != nil {
		t.Fatal(err)
	}
	q := src.Subscribe()
	src.Stop()
	select {
	case <-q.Ready():
		if entries, more := q.Take(nil, 0); len(entries) > 0 || more {
			t.Fatalf("%d entries from a source that never started, more to come %t", len(entries), more)
		}
	case <-time.After(time.Second):
		t.Fatal("the queue of a source stopped unstarted stayed open")
	}
}

// Lines are read the same however the reads fall: without their \n or \r\n,
// the last one though unterminated, a line longer than core.MaxLogEntryBytes
// continued in the next, and in batches of core.BatchEntries at most
func TestLinesAreReadTheSameHoweverTheReadsFall(t *testing.T) {
	long := strings.Repeat("x", 2*core.MaxLogEntryBytes+7)
	input := "first\r\n\nsecond\n" + long + "\r\n" + strings.Repeat("burst\n", 3*core.BatchEntries) + "last"
	want := []string{"first", "", "second", long[:core.MaxLogEntryBytes], long[:core.MaxLogEntryBytes], long[:7]}
	want = append(append(want, slices.Repeat([]string{"burst"}, 3*core.BatchEntries)...), "last")
	for _, size := range []int{4 << 20, 64 << 10, 1021} {
		out := make(chan []string, len(want))
		if err := readLines(&chunked{strings.NewReader(input), size}, out, nil); err != nil {
			t.Fatal(err)
		}
		close(out)
		var got []string
		for batch := range out {
			if len(batch) > core.BatchEntries {
				t.Fatalf("reads of %d bytes: a batch of %d lines", size, len(batch))
			}
			got = append(got, batch...)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("reads of %d bytes: %d lines, want %d", size, len(got), len(want))
		}
	}
}

// chunked gives its reader's bytes at most size a read
type chunked struct {
	r    io.Reader
	size int
}

func (c *chunked) Read(p []byte) (int, error) { return c.r.Read(p[:min(len(p), c.size)]) }
