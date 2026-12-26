package httpchain

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/session"
	ingest "github.com/lixenwraith/logwisp/internal/source/httpchain"
	"github.com/lixenwraith/logwisp/internal/testutil"

	"github.com/lixenwraith/auth"
	"github.com/lixenwraith/log"
)

// deliver has the sink send one event, and waits until its source took it or
// refused it for good
func deliver(t *testing.T, sink *HTTPChainSink, event core.TransportEvent) {
	t.Helper()
	sink.Input().Put(nil, event)
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer sink.Stop()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if stats := sink.sender.Stats(); stats["batches_sent"] != uint64(0) || stats["dropped_batches"] != uint64(0) {
			return
		}
	}
	t.Fatal("the batch was neither taken nor refused in time")
}

func dropped(sink *HTTPChainSink) uint64 { return sink.sender.Stats()["dropped_batches"].(uint64) }

// A redirect is never followed: it would resend the batch wherever the
// response points, plaintext http included.
func TestRedirectIsNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	t.Cleanup(redirector.Close)

	host, port, err := net.SplitHostPort(redirector.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{"host": host, "port": p},
		log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	transient, err := created.(*HTTPChainSink).post(t.Context(), []byte("{}\n"), time.Time{})
	if err == nil || transient {
		t.Fatalf("post = (transient %v, %v), want a permanent error", transient, err)
	}
	if leaked.Load() {
		t.Fatal("the batch followed the redirect")
	}
}

// Under scram a 401 on ingest (an expired token, a reloaded source) logs in
// again, and the held batch is delivered with it, exactly once: the backoff is
// for a source that does not answer
func TestRefusedTokenLogsInAgainAndDeliversOnce(t *testing.T) {
	pki := testutil.NewPKI(t, "edge-01")
	dir := t.TempDir()
	cred, err := auth.NewCredential("edge-01", "edge-01-secret")
	if err != nil {
		t.Fatal(err)
	}
	data, err := (&authz.Credentials{DecoyKey: make([]byte, 32), Users: []*auth.Credential{cred}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	creds, password := filepath.Join(dir, "users.toml"), filepath.Join(dir, "edge-01.pass")
	testutil.WriteFile(t, creds, string(data))
	testutil.WriteFile(t, password, "edge-01-secret\n")

	serverCert, err := tls.LoadX509KeyPair(pki.ServerCert, pki.ServerKey)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{Certificates: []tls.Certificate{serverCert}}
	listener, err := authz.New(&config.AuthOptions{Type: authz.MethodSCRAM, CredentialsFile: creds}, serverTLS, nil, config.ChainListener, authz.HTTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(listener.Close)

	var refused, delivered atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+chain.AuthPath, func(w http.ResponseWriter, r *http.Request) { listener.ServeAuth(w, r) })
	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		if _, status, err := listener.AuthorizeRequest(r); err != nil {
			authz.Refuse(w, status)
			return
		}
		if refused.Add(1) == 1 {
			authz.Refuse(w, http.StatusUnauthorized) // as after a reload
			return
		}
		delivered.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = serverTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{
		"host": "127.0.0.1", "port": p, "backoff_min_ms": int64(60000), "backoff_max_ms": int64(60000),
		"tls":  map[string]any{"enabled": true, "ca_file": pki.CA},
		"auth": map[string]any{"type": "scram", "username": "edge-01", "password_file": password},
	}, log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*HTTPChainSink)
	deliver(t, sink, core.TransportEvent{Time: time.Now(), Payload: []byte("entry")})
	if delivered.Load() != 1 || dropped(sink) != 0 {
		t.Fatalf("delivered %d, dropped %d", delivered.Load(), dropped(sink))
	}
	if logins := listener.Stats()["auth_allowed"]; logins != uint64(2) {
		t.Fatalf("logins = %v, want 2", logins)
	}
}

// The target URL brackets an IPv6 host and escapes its zone: a URL built
// from the raw host could not even form a request.
func TestTargetURLBracketsAnIPv6Host(t *testing.T) {
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	for host, want := range map[string]string{
		"::1":          "http://[::1]:9000/ingest",
		"fe80::1%eth0": "http://[fe80::1%25eth0]:9000/ingest",
	} {
		created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{"host": host, "port": int64(9000)},
			log.NewLogger(), session.NewProxy(manager, "fwd"))
		if err != nil {
			t.Fatal(err)
		}
		if got := created.(*HTTPChainSink).url; got != want {
			t.Errorf("host %q: target %q, want %q", host, got, want)
		}
	}
}

// A link runs over the IPv6 loopback with TLS: the source binds ::1, and the
// sink dials it and verifies the certificate's ::1 address.
func TestLinkOverIPv6LoopbackWithTLS(t *testing.T) {
	testutil.RequireIPv6(t)
	pki := testutil.NewPKI(t, "edge-01")
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)

	src, err := ingest.NewHTTPChainSourcePlugin("in", map[string]any{
		"host": "::1", "port": p,
		"tls": map[string]any{"enabled": true, "cert_file": pki.ServerCert, "key_file": pki.ServerKey},
	}, log.NewLogger(), session.NewProxy(manager, "in"))
	if err != nil {
		t.Fatal(err)
	}
	entries := src.Subscribe()
	if err := src.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Stop)

	created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{
		"host": "::1", "port": p,
		"tls": map[string]any{"enabled": true, "ca_file": pki.CA},
	}, log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*HTTPChainSink)
	deliver(t, sink, core.TransportEvent{Time: time.Now(), Payload: []byte("over IPv6")})
	if dropped(sink) != 0 {
		t.Fatalf("batch not delivered: %v request errors", sink.sender.Stats()["request_errors"])
	}
	select {
	case e := <-testutil.Each(t, entries):
		if e.Message != "over IPv6" {
			t.Fatalf("message %q", e.Message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the source published nothing")
	}
}

// An entry whose source asks is delivered at the source's 2xx: until then its
// batch is held and tried again. A refusal for good ends it for whoever asks.
// What a peer waits for goes alone and at once, for as long as the peer waits,
// and is lost at the first failure, as is the next within that one's backoff.
// What Stop finds undelivered is lost.
func TestAnEntryIsDeliveredAtTheAnswer(t *testing.T) {
	status := make(chan int) // of each request
	bodies := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var got []string
		for line := range bytes.Lines(body) {
			var e core.LogEntry
			chain.DecodeEntry(&e, line, "", true)
			got = append(got, e.Message)
		}
		bodies <- strings.Join(got, " ")
		select {
		case code := <-status:
			w.WriteHeader(code)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.ParseInt(port, 10, 64)
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	const backoff = 200 * time.Millisecond
	created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{"host": "127.0.0.1", "port": p, "flush_interval_ms": int64(50),
		"backoff_min_ms": backoff.Milliseconds(), "backoff_max_ms": backoff.Milliseconds(), "request_timeout_ms": int64(60000)},
		log.NewLogger(), session.NewProxy(manager, "fwd"))
	if err != nil {
		t.Fatal(err)
	}
	sink := created.(*HTTPChainSink)
	answers := make(chan string, 10)
	// asked is an entry whose source asks after it; its peer waits when wait is set
	asked := func(name string, wait time.Duration) core.TransportEvent {
		r := core.NewReceipt(new(core.Run), 1, func(delivered bool) { answers <- fmt.Sprint(name, " ", delivered) })
		if wait > 0 {
			r.Until = time.Now().Add(wait)
		}
		return core.TransportEvent{Entry: core.LogEntry{Time: time.Now(), Message: name, Receipt: r}}
	}
	unasked := core.TransportEvent{Entry: core.LogEntry{Time: time.Now(), Message: "unasked"}}
	want := func(from <-chan string, text string) {
		t.Helper()
		select {
		case got := <-from:
			if got != text {
				t.Fatalf("got %q, want %q", got, text)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing came, want %q", text)
		}
	}
	sink.Input().Put(nil, asked("a", 0), unasked)
	if err := sink.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	want(bodies, "a unasked")
	status <- http.StatusServiceUnavailable
	want(bodies, "a unasked")
	if len(answers) != 0 {
		t.Fatalf("answered %q before any 2xx", <-answers)
	}
	status <- http.StatusNoContent
	want(answers, "a true")

	sink.Input().Put(nil, asked("refused", 0))
	want(bodies, "refused")
	status <- http.StatusBadRequest
	want(answers, "refused true")

	sink.Input().Put(nil, unasked, asked("peer", time.Minute))
	want(bodies, "unasked")
	status <- http.StatusNoContent
	want(bodies, "peer")
	status <- http.StatusServiceUnavailable
	want(answers, "peer false")
	// A source that just failed a peer's batch is not asked for the next one yet
	sink.Input().Put(nil, asked("soon", time.Minute))
	want(answers, "soon false")
	if len(bodies) != 0 {
		t.Fatalf("%q was sent within the backoff of a failure", <-bodies)
	}
	time.Sleep(2 * backoff)

	sink.Input().Put(nil, asked("late", 100*time.Millisecond))
	want(bodies, "late")
	want(answers, "late false") // no answer came: the request ended with its peer's wait
	time.Sleep(2 * backoff)

	sink.Input().Put(nil, asked("cut", 0))
	want(bodies, "cut")
	sink.Stop()
	want(answers, "cut false")
	if d, sent := dropped(sink), len(bodies); d != 1 || sent != 0 {
		t.Fatalf("%d batches dropped, want the one refused; %d more requests than answered for", d, sent)
	}
}

// Stop delivers what is queued and batched, so the end of a finite input
// reaches the source whole, and returns at the flush bound when the source
// stops answering.
func TestStopDeliversTheQueueWithinTheBound(t *testing.T) {
	const n = 250 // three batches of the default 100
	manager := session.NewManager(time.Hour)
	t.Cleanup(manager.Stop)
	// stop queues n entries, starts and stops a sink, and returns how long
	// Stop took and how many entries an answering source received
	stop := func(answering bool) (time.Duration, int64) {
		var received atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if !answering {
				<-r.Context().Done() // the sink gave up
				return
			}
			received.Add(int64(bytes.Count(body, []byte("\n"))))
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		p, _ := strconv.ParseInt(port, 10, 64)
		created, err := NewHTTPChainSinkPlugin("fwd", map[string]any{"host": "127.0.0.1", "port": p},
			log.NewLogger(), session.NewProxy(manager, "fwd"))
		if err != nil {
			t.Fatal(err)
		}
		sink := created.(*HTTPChainSink)
		for range n {
			sink.Input().Put(nil, core.TransportEvent{Time: time.Now(), Payload: []byte("entry")})
		}
		if err := sink.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		sink.Stop()
		return time.Since(start), received.Load()
	}
	if _, got := stop(true); got != n {
		t.Fatalf("the source received %d of %d entries", got, n)
	}
	if d, _ := stop(false); d > 3500*time.Millisecond {
		t.Fatalf("Stop took %v past a 2 s flush bound", d)
	}
}
