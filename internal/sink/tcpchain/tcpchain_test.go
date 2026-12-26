package tcpchain

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"

	"github.com/lixenwraith/log"
)

var taken = &chain.Answer{Status: http.StatusNoContent}

// standIn is a tcp_chain source for the sink under test, on a port of its own:
// after a link's hello it gives answer each frame's body and writes what that
// returns, nil leaving the frame unanswered and one without a status ending
// the link. links counts the connections it took.
func standIn(t *testing.T, answer func(link int, conn net.Conn, body string) *chain.Answer) (port int64, links *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	links = new(atomic.Int64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(link int) {
				defer conn.Close()
				r := bufio.NewReaderSize(conn, chain.MaxControlLine)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				for {
					var frame chain.Frame
					body := make([]byte, 0)
					if chain.ReadLine(r, &frame) == nil {
						body = make([]byte, frame.Bytes)
					}
					if _, err := io.ReadFull(r, body); err != nil || len(body) == 0 {
						return
					}
					a := answer(link, conn, string(body))
					if a == nil {
						<-t.Context().Done()
						return
					}
					if conn.Write(chain.AppendLine(nil, a)); a.Status == 0 {
						return
					}
				}
			}(int(links.Add(1)) - 1)
		}
	}()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ = strconv.ParseInt(p, 10, 64)
	return port, links
}

func newSink(t *testing.T, options map[string]any) *TCPChainSink {
	t.Helper()
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	options["host"] = "127.0.0.1"
	created, err := NewTCPChainSinkPlugin("fwd", options, log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	return created.(*TCPChainSink)
}

func entry(text string) core.TransportEvent {
	return core.TransportEvent{Entry: core.LogEntry{Time: time.Now(), Message: text}}
}

// A source that refuses each link right after the hello, as a scram source
// does to a sink without credentials, is retried with growing delays, not in
// a tight loop that logs an established link every round.
func TestRefusingSourceIsRetriedWithBackoff(t *testing.T) {
	port, links := standIn(t, func(int, net.Conn, string) *chain.Answer {
		return &chain.Answer{Error: "authentication required"}
	})
	sink := newSink(t, map[string]any{"port": port, "backoff_min_ms": int64(20), "backoff_max_ms": int64(5000)})
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Stop)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		sink.Input().Offer(entry("refused"))
		time.Sleep(5 * time.Millisecond)
	}
	// 20 ms doubling reaches 1.5 s in about 7 attempts; a constant delay
	// would take dozens
	if n := links.Load(); n > 10 {
		t.Fatalf("%d connections in 1.5 s against a refusing source", n)
	}
}

// A link its source closed while it idled, as the source's idle timeout does,
// is dialled again for the next batch, which counts as no failure
func TestALinkTheSourceClosedIsDialledAgain(t *testing.T) {
	got := make(chan string, 4)
	port, links := standIn(t, func(link int, conn net.Conn, body string) *chain.Answer {
		if got <- body; link == 0 {
			time.AfterFunc(100*time.Millisecond, func() { conn.Close() })
		}
		return taken
	})
	sink := newSink(t, map[string]any{"port": port, "backoff_min_ms": int64(60000)})
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Stop)
	for i, wait := range []time.Duration{0, 300 * time.Millisecond} {
		time.Sleep(wait)
		sink.Input().Put(nil, entry(fmt.Sprint("entry ", i)))
		select {
		case body := <-got:
			if !strings.Contains(body, fmt.Sprint("entry ", i)) {
				t.Fatalf("batch %d holds %q", i, body)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("entry %d did not arrive", i)
		}
	}
	for deadline := time.Now().Add(2 * time.Second); sink.sender.Stats()["batches_sent"] != uint64(2) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if stats := sink.sender.Stats(); stats["batches_sent"] != uint64(2) || stats["request_errors"] != uint64(0) || links.Load() != 2 {
		t.Fatalf("%v batches sent with %v errors over %d links, want 2 with none over 2", stats["batches_sent"], stats["request_errors"], links.Load())
	}
}

// A batch its source does not answer in time is held, and sent again whole on
// a new link: what a source took and could not say is sent twice, never lost
func TestABatchNotAnsweredIsSentAgain(t *testing.T) {
	got := make(chan string, 4)
	port, _ := standIn(t, func(link int, _ net.Conn, body string) *chain.Answer {
		if got <- fmt.Sprint(link, " ", strings.Count(body, "\n")); link == 0 {
			return nil // a source that hangs
		}
		return taken
	})
	sink := newSink(t, map[string]any{"port": port, "request_timeout_ms": int64(100), "backoff_min_ms": int64(10), "backoff_max_ms": int64(10)})
	sink.Input().Put(nil, entry("one"), entry("two"), entry("three"))
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Stop)
	for _, want := range []string{"0 3", "1 3"} {
		select {
		case link := <-got:
			if link != want {
				t.Fatalf("link and lines %q, want %q", link, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no batch on link %q", want)
		}
	}
	for deadline := time.Now().Add(2 * time.Second); sink.sender.Stats()["batches_sent"] != uint64(1) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if stats, n := sink.sender.Stats(), sink.GetStats().TotalProcessed; stats["batches_sent"] != uint64(1) || stats["request_errors"] != uint64(1) || n != 3 {
		t.Fatalf("%v batches sent, %v errors, %d entries delivered; want 1, 1 and 3", stats["batches_sent"], stats["request_errors"], n)
	}
}

// Stop delivers what is queued, so the end of a finite input reaches the
// source whole, and returns at the flush bound when the source stops answering.
func TestStopDeliversTheQueueWithinTheBound(t *testing.T) {
	const n = 2000 // of 8 KiB: more than a stalled source's socket buffers hold
	padding := strings.Repeat("x", 8192)
	// stop queues n entries, starts and stops a sink, and returns how long
	// Stop took and how many entries a source that answers received
	stop := func(answers bool) (time.Duration, int64) {
		var lines atomic.Int64
		port, _ := standIn(t, func(_ int, _ net.Conn, body string) *chain.Answer {
			if !answers {
				return nil
			}
			lines.Add(int64(strings.Count(body, "\n")))
			return taken
		})
		sink := newSink(t, map[string]any{"port": port, "buffer_size": int64(n)})
		for i := range n {
			sink.Input().Put(nil, entry(fmt.Sprint("entry ", i, " ", padding)))
		}
		if err := sink.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		sink.Stop()
		return time.Since(start), lines.Load()
	}
	if _, got := stop(true); got != n {
		t.Fatalf("the source received %d of %d entries", got, n)
	}
	if d, _ := stop(false); d > 3500*time.Millisecond {
		t.Fatalf("Stop took %v past a 2 s flush bound", d)
	}
}
