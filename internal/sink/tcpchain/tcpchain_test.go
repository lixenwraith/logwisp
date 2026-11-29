package tcpchain

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"

	"github.com/lixenwraith/log"
)

// A source that refuses each link right after the hello, as a scram source
// does to a sink without credentials, is retried with growing delays, not in
// a tight loop that logs an established link every round.
func TestRefusingSourceIsRetriedWithBackoff(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepts atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			bufio.NewReader(conn).ReadString('\n')
			conn.Write([]byte(`{"error":"authentication required"}` + "\n"))
			conn.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewTCPChainSinkPlugin("fwd", map[string]any{
		"host": "127.0.0.1", "port": p, "backoff_min_ms": int64(20), "backoff_max_ms": int64(5000),
	}, log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*TCPChainSink)
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Stop)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		select {
		case sink.Input() <- core.TransportEvent{Time: time.Now(), Payload: []byte("entry")}:
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 20 ms doubling reaches 1.5 s in about 7 attempts; a constant delay
	// would take dozens
	if n := accepts.Load(); n > 10 {
		t.Fatalf("%d connections in 1.5 s against a refusing source", n)
	}
}

// A link its source closes after it outlived backoff_min_ms, as the source's
// idle timeout does, is dialled again for the next entry: no write fails
func TestALinkTheSourceClosedIsDialledAgain(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	entries := make(chan string, 4)
	go func() {
		for first := true; ; first = false {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn, idle bool) {
				defer conn.Close()
				if idle { // the first link is closed as an idle one is
					time.AfterFunc(200*time.Millisecond, func() { conn.Close() })
				}
				scanner := bufio.NewScanner(conn)
				for scanner.Scan() {
					if line := scanner.Text(); strings.Contains(line, "entry") {
						entries <- line
					}
				}
			}(conn, first)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewTCPChainSinkPlugin("fwd", map[string]any{
		"host": "127.0.0.1", "port": p, "backoff_min_ms": int64(50),
	}, log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*TCPChainSink)
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Stop)
	for i, wait := range []time.Duration{0, 400 * time.Millisecond} {
		time.Sleep(wait)
		sink.Input() <- core.TransportEvent{Time: time.Now(), Payload: fmt.Appendf(nil, "entry %d", i)}
		select {
		case <-entries:
		case <-time.After(2 * time.Second):
			t.Fatalf("entry %d did not arrive", i)
		}
	}
	if n := sink.writeErrors.Load(); n != 0 {
		t.Fatalf("%d write errors on a link the source closed", n)
	}
}

// Stop delivers what is queued, so the end of a finite input reaches the
// source whole, and returns at the flush bound when the source stops reading.
func TestStopDeliversTheQueueWithinTheBound(t *testing.T) {
	const n = 2000 // of 8 KiB: more than a stalled source's socket buffers hold
	padding := strings.Repeat("x", 8192)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	// stop queues n entries, starts and stops a sink, and returns how long
	// Stop took and how many entries a reading source received
	stop := func(reading bool) (time.Duration, int) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		lines := make(chan int, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			if !reading {
				<-t.Context().Done()
				return
			}
			count, scanner := -1, bufio.NewScanner(conn) // -1: the hello
			scanner.Buffer(nil, 64*1024)
			for scanner.Scan() {
				count++
			}
			lines <- count
		}()
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		p, _ := strconv.ParseInt(port, 10, 64)
		created, err := NewTCPChainSinkPlugin("fwd", map[string]any{
			"host": "127.0.0.1", "port": p, "buffer_size": int64(n), // writes time out at 5 s
		}, log.NewLogger(), session.NewProxy(manager, "fwd"))
		if err != nil {
			t.Fatal(err)
		}
		sink := created.(*TCPChainSink)
		for i := range n {
			sink.Input() <- core.TransportEvent{Time: time.Now(), Payload: fmt.Appendf(nil, "entry %d %s", i, padding)}
		}
		if err := sink.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		sink.Stop()
		d := time.Since(start)
		if !reading {
			return d, 0
		}
		select {
		case got := <-lines:
			return d, got
		case <-time.After(5 * time.Second):
			return d, 0
		}
	}
	if _, got := stop(true); got != n {
		t.Fatalf("the source received %d of %d entries", got, n)
	}
	if d, _ := stop(false); d > 3500*time.Millisecond {
		t.Fatalf("Stop took %v past a 2 s flush bound", d)
	}
}

// A write that fails partway resends from the first line the socket did not
// take whole: a line it took is not sent twice, nor one sent in part
func TestFailedWriteResendsFromTheFirstLineNotTakenWhole(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	received := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		r.ReadString('\n') // the hello
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		rest, _ := io.ReadAll(r)
		received <- rest
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewTCPChainSinkPlugin("fwd", map[string]any{"host": "127.0.0.1", "port": p, "backoff_min_ms": int64(1)},
		log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*TCPChainSink)
	batch := []byte("one\ntwo\nthree\n")
	sink.conn = &failingConn{take: len("one\ntw")}
	if !sink.deliver(t.Context(), batch) {
		t.Fatal("not delivered")
	}
	sink.closeConn()
	if got := <-received; !bytes.Equal(got, []byte("two\nthree\n")) {
		t.Fatalf("the next link received %q", got)
	}
}

// failingConn takes the first take bytes written, then fails
type failingConn struct {
	net.Conn
	take int
}

func (c *failingConn) Write(p []byte) (int, error) {
	return min(c.take, len(p)), errors.New("connection reset")
}

func (c *failingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *failingConn) Close() error                     { return nil }
