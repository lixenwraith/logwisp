package httpchain

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

// A batch is published whole or not at all: a line over 1 MiB (400) or a body
// over max_body_bytes (413) publishes nothing, a malformed line is skipped
func TestBatchIsPublishedWholeOrNotAtAll(t *testing.T) {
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
	created, err := NewHTTPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": p, "max_body_bytes": int64(2 << 20)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*HTTPChainSource)
	entries := src.Subscribe()
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	good := `{"msg":"a"}` + "\n" + `{"msg":"b"}` + "\r\n"
	for _, c := range []struct {
		body           string
		status, posted int
	}{
		{good + `not json` + "\n" + `{"msg":"c"}`, http.StatusNoContent, 3},
		{good + `{"msg":"` + strings.Repeat("x", core.MaxLogEntryBytes) + `"}` + "\n", http.StatusBadRequest, 0},
		{good + strings.Repeat(`{"msg":"padding to pass the body cap"}`+"\n", 60000), http.StatusRequestEntityTooLarge, 0},
	} {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/ingest", strings.NewReader(c.body))
		req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.status || entries.Len() != c.posted {
			t.Fatalf("%d-byte batch: status %d with %d entries published, want %d with %d",
				len(c.body), resp.StatusCode, entries.Len(), c.status, c.posted)
		}
		got, _ := entries.Take(nil, 0)
		for _, e := range got {
			if !bytes.Contains([]byte("abc"), []byte(e.Message)) {
				t.Fatalf("published %q", e.Message)
			}
		}
	}
	if _, _, n := src.recv.Counts(); n != 1 {
		t.Fatalf("%d parse errors, want 1", n)
	}
}

// A batch the pipeline cannot take whole gets 503, which the sink retries,
// and publishes nothing: no entry is acknowledged that a full queue dropped
func TestABatchThePipelineCannotTakeIsRefusedWhole(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewHTTPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": int64(1), "buffer_size": int64(4)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*HTTPChainSource)
	entries := src.Subscribe()
	post := func(n int) int {
		req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(strings.Repeat(`{"msg":"m"}`+"\n", n)))
		req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
		rec := httptest.NewRecorder()
		src.handleIngest(rec, req)
		return rec.Code
	}
	if code := post(3); code != http.StatusNoContent || entries.Len() != 3 {
		t.Fatalf("first batch: %d, %d queued", code, entries.Len())
	}
	if code := post(2); code != http.StatusServiceUnavailable || entries.Len() != 3 {
		t.Fatalf("a batch with no room: %d, %d queued", code, entries.Len())
	}
	entries.Take(nil, 1)
	if _, dropped, _ := src.recv.Counts(); post(2) != http.StatusNoContent || entries.Len() != 4 || dropped != 0 {
		t.Fatalf("once there is room: %d queued, %d dropped", entries.Len(), dropped)
	}
}

// A batch gets its 204 once the pipeline's queue has it. Asked to confirm, once
// the sink has all of it: one entry lost, or none yet when
// confirm_timeout_ms is over, it gets 503, and what is left of it is delivered
// no more, as its sender sends it again. One larger than the queue goes through
// as that empties, and holds up no batch behind it.
func TestABatchIsAcknowledgedOnceItsEntriesAre(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	source := func(options map[string]any) *HTTPChainSource {
		options["host"], options["port"], options["buffer_size"] = "127.0.0.1", int64(1), int64(4)
		created, err := NewHTTPChainSourcePlugin("in", options, log.NewLogger(), session.NewProxy(manager, "in"))
		if err != nil {
			t.Fatal(err)
		}
		return created.(*HTTPChainSource)
	}
	request := func(n int) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(strings.Repeat(`{"msg":"m"}`+"\n", n)))
		req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
		return req
	}
	plain := source(map[string]any{})
	queued, rec := plain.Subscribe(), httptest.NewRecorder()
	plain.handleIngest(rec, request(3))
	if got, _ := queued.Take(nil, 0); rec.Code != http.StatusNoContent || len(got) != 3 || got[0].Receipt != nil {
		t.Fatalf("without confirm: %d, %d entries queued that nobody settled", rec.Code, len(got))
	}

	src := source(map[string]any{"confirm": true, "confirm_timeout_ms": int64(300)})
	src.Ask() // as the pipeline does once the sink it waits for can say
	queues := []*core.Queue[core.LogEntry]{src.Subscribe(), src.Subscribe()}
	// post sends n entries and settles each queue's as they come: as lost from the
	// one lose on, and not at all from the one leave on
	post := func(n, lose, leave int) (code int, left []*core.Receipt) {
		t.Helper()
		answered := make(chan struct{})
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, q := range queues {
			wg.Go(func() {
				var entries []core.LogEntry
				for got := 0; got < n; {
					select {
					case <-q.Ready():
					case <-answered:
						return
					}
					entries, _ = q.Take(entries[:0], 0)
					for _, e := range entries {
						if got++; got < leave {
							e.Receipt.Settle(1, got < lose)
							continue
						}
						mu.Lock()
						left = append(left, e.Receipt)
						mu.Unlock()
					}
				}
			})
		}
		rec := httptest.NewRecorder()
		src.handleIngest(rec, request(n))
		close(answered)
		wg.Wait()
		return rec.Code, left
	}
	const all = 1 << 20
	if code, _ := post(3, all, all); code != http.StatusNoContent {
		t.Fatalf("all delivered: %d", code)
	}
	if code, _ := post(3*core.BatchEntries, all, all); code != http.StatusNoContent {
		t.Fatalf("a batch larger than the queue: %d", code)
	}
	if code, _ := post(3, 3, all); code != http.StatusServiceUnavailable {
		t.Fatalf("one lost: %d", code)
	}
	code, left := post(3, all, 3)
	if code != http.StatusServiceUnavailable || len(left) != 2 || !left[0].Urgent() || !left[0].Lost() {
		t.Fatalf("one of each queue not settled in time: %d, %d left, a peer waits %v, given up %v", code, len(left), left[0].Urgent(), left[0].Lost())
	}
	// Nobody takes: the large batch waits for room, and the next is refused meanwhile
	large := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		src.handleIngest(rec, request(2*core.BatchEntries))
		large <- rec.Code
	}()
	for deadline := time.Now().Add(5 * time.Second); queues[0].Len() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	rec = httptest.NewRecorder()
	src.handleIngest(rec, request(1))
	if rec.Code != http.StatusServiceUnavailable || len(large) != 0 {
		t.Fatalf("a batch behind a large one that waits: %d, the large one answered first: %v", rec.Code, len(large) != 0)
	}
	if code := <-large; code != http.StatusServiceUnavailable {
		t.Fatalf("a large batch nobody takes: %d", code)
	}
	if n := src.rejectedRequests.Load(); n != 4 {
		t.Fatalf("%d batches counted as refused, want 4", n)
	}
}

// The bodies being read are bounded together, 64 of max_body_bytes: a batch
// past the bound gets 503 while the others are held, and those arrive whole
func TestBodiesInFlightAreBoundedTogether(t *testing.T) {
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
	created, err := NewHTTPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": p, "max_body_bytes": int64(1000)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*HTTPChainSource)
	src.Subscribe()
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)
	line := append(bytes.Repeat([]byte("x"), 997), '\n') // not JSON: the count of bytes is what matters
	post := func(body io.Reader) int {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/ingest", body)
		req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	finish, held := make(chan struct{}), make(chan int, source.BodiesInFlight)
	for range source.BodiesInFlight {
		go func() {
			body, w := io.Pipe()
			go func() {
				w.Write(line[:len(line)-1]) // held one byte short of its end
				<-finish
				w.Write(line[len(line)-1:])
				w.Close()
			}()
			held <- post(body)
		}()
	}
	for deadline := time.Now().Add(5 * time.Second); src.recv.Held() < source.BodiesInFlight*int64(len(line)-1); {
		if time.Sleep(time.Millisecond); time.Now().After(deadline) {
			t.Fatalf("%d bytes in flight, want the %d held", src.recv.Held(), source.BodiesInFlight*(len(line)-1))
		}
	}
	if status := post(bytes.NewReader(line)); status != http.StatusServiceUnavailable {
		t.Fatalf("a batch past the bound got %d, want 503", status)
	}
	close(finish)
	for range source.BodiesInFlight {
		if status := <-held; status != http.StatusNoContent {
			t.Fatalf("a batch within the bound got %d, want 204", status)
		}
	}
	if n := src.recv.Held(); n != 0 {
		t.Fatalf("%d bytes still counted in flight", n)
	}
}

// The session cache drops the keys of sessions the manager has expired, not
// keeping one per address a sender ever came from
func TestExpiredSessionsLeaveTheCache(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	proxy := session.NewProxy(manager, "in")
	src := &HTTPChainSource{proxy: proxy, sessions: map[string]string{}}
	for i := range 1000 {
		proxy.RemoveSession(src.sessionFor("10.0.0."+strconv.Itoa(i), "edge", "", nil, authz.Identity{})) // as idle expiry does
	}
	if n := len(src.sessions); n > 64 {
		t.Fatalf("%d keys cached for no live session", n)
	}
}

// The cache holds maxSessions sessions: a sender past them is served without
// one, however many addresses it comes from, until some expire
func TestTheSessionCacheIsBounded(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	proxy := session.NewProxy(manager, "in")
	src := &HTTPChainSource{proxy: proxy, sessions: map[string]string{}}
	addr := func(i int) string {
		return "10." + strconv.Itoa(i>>16) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255)
	}
	for i := range maxSessions + 100 {
		src.sessionFor(addr(i), "edge", "", nil, authz.Identity{})
	}
	first := src.sessionFor(addr(0), "edge", "", nil, authz.Identity{})
	if n := manager.GetSessionCount(); n != maxSessions || len(src.sessions) != maxSessions || first == "" {
		t.Fatalf("%d sessions, %d keys, the first sender's %q; want %d of each and a session", n, len(src.sessions), first, maxSessions)
	}
	proxy.RemoveSession(first) // as idle expiry does
	src.swept = time.Now().Add(-2 * time.Minute)
	if src.sessionFor("192.0.2.1", "edge", "", nil, authz.Identity{}) == "" {
		t.Fatal("no session for a new sender once one expired")
	}
}

// A session is one address and identity: the node labels a sender declares
// share it, another identity at the address gets its own
func TestSessionIsOneAddressAndIdentity(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	src := &HTTPChainSource{proxy: session.NewProxy(manager, "in"), sessions: map[string]string{}}
	first := src.sessionFor("192.0.2.1", "edge-1", "", nil, authz.Identity{Name: "a"})
	if src.sessionFor("192.0.2.1", "edge-2", "", nil, authz.Identity{Name: "a"}) != first ||
		src.sessionFor("192.0.2.1", "edge-1", "", nil, authz.Identity{Name: "b"}) == first {
		t.Fatal("a session follows the node label, or two identities share one")
	}
}

// A batch whose handler outlives Stop is refused with 503, which the sink
// retries, instead of being offered to a closed subscriber queue
func TestBatchAfterStopIsRefused(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewHTTPChainSourcePlugin("in", map[string]any{"host": "127.0.0.1", "port": int64(1)},
		log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	src := created.(*HTTPChainSource)
	entries := src.Subscribe()
	src.Stop()
	req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(`{"msg":"late"}`+"\n"))
	req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
	rec := httptest.NewRecorder()
	src.handleIngest(rec, req)
	if got, more := entries.Take(nil, 0); len(got) > 0 || more || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d after Stop, want %d with nothing published", rec.Code, http.StatusServiceUnavailable)
	}
}
