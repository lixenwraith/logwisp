package tcpchain

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/session"

	"github.com/lixenwraith/log"
)

// A burst of connections is admitted up to max_connections and no further:
// each takes its slot before the check, not once its handler runs
func TestBurstIsAdmittedUpToMaxConnections(t *testing.T) {
	const limit, burst = 4, 300
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewTCPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": p, "max_connections": int64(limit)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*TCPChainSource)
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	// A refused connection is closed at once; an admitted one waits for its hello
	open := make(chan bool, burst)
	for range burst {
		go func() {
			conn, err := net.Dial("tcp4", addr)
			if err != nil {
				open <- false
				return
			}
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(time.Second))
			_, err = conn.Read(make([]byte, 1))
			open <- os.IsTimeout(err)
		}()
	}
	admitted := 0
	for range burst {
		if <-open {
			admitted++
		}
	}
	if admitted != limit {
		t.Fatalf("admitted %d of a burst of %d, max_connections %d", admitted, burst, limit)
	}
}

// A frame is answered as its batch fares, in the HTTP mapping's statuses: taken
// whole, with how many entries; refused whole while the pipeline has no room;
// one over max_body_bytes refused for good, which ends the link, its body
// unread. A hello of the line stream's version gets no link.
func TestAFrameIsAnsweredAsItsBatchFares(t *testing.T) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	_, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewTCPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": p, "buffer_size": int64(4), "max_body_bytes": int64(200)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*TCPChainSource)
	entries := src.Subscribe()
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	dial := func(hello string) (net.Conn, *bufio.Reader) {
		conn, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write([]byte(hello + "\n"))
		return conn, bufio.NewReader(conn)
	}
	conn, r := dial(`{"logwisp":2,"node":"edge"}`)
	// send writes a frame of n lines, or a head alone that declares so many bytes
	send := func(n int, declared int64) (answer chain.Answer) {
		t.Helper()
		body := strings.Repeat(`{"msg":"m"}`+"\n", n)
		if n > 0 {
			declared = int64(len(body))
		}
		conn.Write(append(chain.AppendLine(nil, chain.Frame{Bytes: declared}), body...))
		if err := chain.ReadLine(r, &answer); err != nil {
			t.Fatalf("no answer to a frame of %d lines: %v", n, err)
		}
		return answer
	}
	if a := send(3, 0); a.Status != http.StatusNoContent || a.Accepted != 3 || entries.Len() != 3 {
		t.Fatalf("a first frame: %+v, %d queued", a, entries.Len())
	}
	if a := send(2, 0); a.Status != http.StatusServiceUnavailable || entries.Len() != 3 {
		t.Fatalf("a frame with no room: %+v, %d queued", a, entries.Len())
	}
	entries.Take(nil, 1)
	if a := send(2, 0); a.Status != http.StatusNoContent || entries.Len() != 4 {
		t.Fatalf("once there is room: %+v, %d queued", a, entries.Len())
	}
	if a := send(0, 201); a.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("a frame over max_body_bytes: %+v", a)
	}
	if _, err := r.ReadByte(); err != io.EOF {
		t.Fatalf("the link stands after a frame whose body was not read: %v", err)
	}
	_, old := dial(`{"logwisp":1,"node":"edge"}` + "\n" + `{"msg":"m"}`)
	if _, err := old.ReadByte(); err != io.EOF || entries.Len() != 4 {
		t.Fatalf("a line stream's hello: %v, %d queued", err, entries.Len())
	}
	if n := src.rejectedBatches.Load(); n != 2 {
		t.Fatalf("%d batches counted as refused, want 2", n)
	}
}

// An accept error that persists, such as EMFILE, is retried after a growing
// delay, not at once in a loop that pins a CPU and floods the log
func TestAcceptErrorsAreRetriedAfterADelay(t *testing.T) {
	l := &failingListener{closed: make(chan struct{})}
	src := &TCPChainSource{listener: l, logger: log.NewLogger()}
	ctx, cancel := context.WithCancel(t.Context())
	src.ctx = ctx
	src.wg.Add(1)
	go src.acceptLoop()
	time.Sleep(200 * time.Millisecond)
	cancel()
	close(l.closed)
	src.wg.Wait()
	// 5, 10, 20, 40, 80 ms: six tries fit in 200 ms
	if n := l.calls.Load(); n > 8 {
		t.Fatalf("%d accepts in 200 ms of errors", n)
	}
}

type failingListener struct {
	net.Listener
	calls  atomic.Int64
	closed chan struct{}
}

func (l *failingListener) Accept() (net.Conn, error) {
	l.calls.Add(1)
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
		return nil, syscall.EMFILE
	}
}
