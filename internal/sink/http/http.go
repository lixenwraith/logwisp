package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/netacl"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"
	"github.com/lixenwraith/logwisp/internal/tlsx"
	"github.com/lixenwraith/logwisp/internal/version"

	"github.com/lixenwraith/log"
)

func init() {
	if err := plugin.RegisterSink("http", NewHTTPSinkPlugin); err != nil {
		panic(fmt.Sprintf("failed to register http sink: %v", err))
	}
}

// A request, headers and body, is read within readTimeout, which also bounds
// the TLS handshake; a connection idle between requests closes after
// idleTimeout, past the 60 s upstream keep-alive of common proxies so that
// they close first. Vars so tests can shorten them.
var readTimeout, idleTimeout = 10 * time.Second, 2 * time.Minute

// HTTPSink streams log entries via Server-Sent Events
// Server.WriteTimeout is deliberately unset (it would terminate long-lived SSE streams)
// per-write deadlines are applied via http.ResponseController
type HTTPSink struct {
	// Plugin identity and session management
	id    string
	proxy *session.Proxy

	// Configuration
	config  *config.HTTPSinkOptions
	addr    string
	network string

	// Network
	server *http.Server

	// Application
	input    *core.Queue[core.TransportEvent]
	logger   *log.Logger
	refusals *netacl.Reporter

	// Client registry, and the last replay_lines entries, under clientsMu
	clients      map[uint64]*sseClient
	clientsPeak  int      // the most clients held since the map was built
	replay       [][]byte // a ring once full, its oldest at replayNext
	replayNext   int
	clientsMu    sync.Mutex
	nextClientID atomic.Uint64
	writeTimeout time.Duration
	keepalive    time.Duration

	// TLS
	tlsConfig *tls.Config

	// Authorization
	auth *authz.Policy
	acl  *netacl.Policy
	web  map[string]http.Handler // GET paths of the browser files and the root

	// Runtime. Stop closes flush; the broker then moves what remains of its
	// input to tail and closes flushed; each stream writes its queue, tail
	// and the disconnect event on its own, until flushBy.
	done      chan struct{}
	flush     chan struct{}
	flushed   chan struct{}
	flushBy   time.Time
	tail      [][]byte // read only once flushed is closed
	stopOnce  sync.Once
	wg        sync.WaitGroup
	startTime time.Time

	// Statistics
	activeClients   atomic.Int64
	totalProcessed  atomic.Uint64
	droppedWrites   atomic.Uint64
	rejectedClients atomic.Uint64
	lastProcessed   core.AtomicTime
}

// sseClient is a registered stream consumer with a bounded send queue
type sseClient struct {
	send      *core.Queue[[]byte]
	sessionID string
	rc        *http.ResponseController // eviction cuts a write a stalled peer blocks
}

// NewHTTPSinkPlugin creates a http sink through plugin factory
func NewHTTPSinkPlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (sink.Sink, error) {
	opts, err := config.Decode[config.HTTPSinkOptions]("sink", "http", configMap)
	if err != nil {
		return nil, err
	}
	network, err := core.Network(opts.Host)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := tlsx.Server(opts.TLS, opts.Host)
	if err != nil {
		return nil, err
	}
	kind := netacl.HTTP
	if opts.Auth != nil && len(opts.Auth.TrustedProxies) > 0 {
		kind = netacl.HTTPProxied
	}
	refusals := netacl.NewReporter(logger, "http_sink", id)
	aclPolicy, err := netacl.New(opts.ACL, opts.Host, kind, refusals)
	if err != nil {
		return nil, err
	}
	authPolicy, err := authz.New(opts.Auth, tlsCfg, aclPolicy, config.Listener, authz.HTTP)
	if err != nil {
		return nil, err
	}
	web, err := webHandlers(opts, authPolicy)
	if err != nil {
		return nil, err
	}

	h := &HTTPSink{
		id:           id,
		proxy:        proxy,
		config:       opts,
		addr:         net.JoinHostPort(opts.Host, strconv.FormatInt(opts.Port, 10)),
		network:      network,
		input:        core.NewQueue[core.TransportEvent](int(opts.BufferSize)),
		done:         make(chan struct{}),
		flush:        make(chan struct{}),
		flushed:      make(chan struct{}),
		logger:       logger,
		refusals:     refusals,
		clients:      make(map[uint64]*sseClient),
		writeTimeout: time.Duration(opts.WriteTimeoutMS) * time.Millisecond,
		keepalive:    core.StreamKeepaliveInterval,
		tlsConfig:    tlsCfg,
		auth:         authPolicy,
		acl:          aclPolicy,
		web:          web,
	}

	logger.Info("msg", "HTTP sink initialized",
		"component", "http_sink",
		"instance_id", id,
		"host", opts.Host,
		"port", opts.Port,
		"stream_path", opts.StreamPath,
		"status_path", opts.StatusPath,
		"tls", tlsCfg != nil,
		"mtls", tlsCfg != nil && tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert,
		"auth", authPolicy.Describe(),
		"acl", aclPolicy.Describe(),
		"login_page", opts.LoginPage,
		"viewer_page", web[chain.AuthPath+"/view"] != nil)
	tlsx.LogWarnings(logger, "http_sink", id, opts.TLS, true)
	authPolicy.LogStartup(logger, "http_sink", id, false)
	netacl.WarnOpen(refusals, opts.Host, authPolicy.Enabled(), aclPolicy)
	return h, nil
}

// Capabilities returns supported capabilities
func (h *HTTPSink) Capabilities() []core.Capability {
	// Its broker waits on no client, so dispatch waiting on it loses nothing
	caps := []core.Capability{core.CapSessionAware, core.CapMultiSession, core.CapBackpressure}
	if h.tlsConfig != nil {
		caps = append(caps, core.CapTLS)
	}
	if h.auth.BehindProxy() {
		caps = append(caps, core.CapProxyTLS)
	}
	if h.auth.Enabled() {
		caps = append(caps, core.CapAuth) // authorizes clients, not just the CA
	}
	return caps
}

// Input returns the queue transport events are offered to
func (h *HTTPSink) Input() *core.Queue[core.TransportEvent] {
	return h.input
}

// Start binds the listener and serves stream/status endpoints
func (h *HTTPSink) Start(ctx context.Context) error {
	// TLS is applied via server.TLSConfig + ServeTLS below, not by wrapping
	// ln; net/http then owns handshake, ALPN (h2), and per-conn errors.
	ln, err := core.Listen(ctx, &net.ListenConfig{}, h.network, h.addr)
	if err != nil {
		return fmt.Errorf("http sink bind %s: %w", h.addr, err)
	}
	return h.serve(ctx, ln)
}

// serve owns an already-bound listener, allowing tests to reserve an ephemeral
// port and exercise the same routing and worker lifecycle as Start.
func (h *HTTPSink) serve(ctx context.Context, ln net.Listener) error {
	if err := h.auth.Start(); err != nil {
		ln.Close()
		return err
	}
	ln = h.acl.Listener(ln)
	mux := http.NewServeMux()
	// Method-scoped patterns: mux answers 405 with Allow header on non-GET
	mux.HandleFunc(http.MethodGet+" "+exact(h.config.StreamPath), h.handleStream)
	mux.HandleFunc(http.MethodGet+" "+exact(h.config.StatusPath), h.handleStatus)
	// A GET pattern also serves HEAD, and a HEAD stream is a registered client
	// whose body writes are discarded: it never reads, so nothing but the peer
	// closing the connection ends it. The status path answers one either way.
	// Every other method's 405 then names GET alone, not the HEAD refused.
	mux.HandleFunc(http.MethodHead+" "+exact(h.config.StreamPath), streamGETOnly)
	mux.HandleFunc(exact(h.config.StreamPath), streamGETOnly)

	// One wrapper covers stream and status, and keeps the handlers themselves
	// unaware of authorization; a nil policy admits every request. Login, the
	// browser files and the root sit outside it; all but login, which SCRAM
	// throttling limits, count in the per-client request rate. In proxy mode
	// everything sits behind the proxy gate.
	limit := func(next http.Handler) http.Handler { return h.acl.Requests(next, clientAddr) }
	outer := http.NewServeMux()
	outer.HandleFunc(http.MethodPost+" "+chain.AuthPath, h.handleAuth)
	for p, file := range h.web {
		outer.Handle(http.MethodGet+" "+p, limit(file))
	}
	outer.Handle("/", limit(h.authMiddleware(mux)))
	var handler http.Handler = outer
	if h.auth.BehindProxy() {
		handler = h.proxyGate(outer)
	}

	h.server = &http.Server{
		Handler: handler,
		// net/http clears the read deadline once a body-less request reaches
		// its handler, so streams outlive ReadTimeout; WriteTimeout would not.
		ReadTimeout: readTimeout,
		IdleTimeout: idleTimeout,
		ConnContext: netacl.ConnContext,
		ErrorLog:    h.refusals.ErrorLog(),
	}
	h.startTime = time.Now()

	h.wg.Add(1)
	go h.brokerLoop()

	serve := h.server.Serve
	if h.tlsConfig != nil {
		h.server.TLSConfig = h.tlsConfig
		serve = func(l net.Listener) error { return h.server.ServeTLS(l, "", "") }
	}

	go func() {
		if err := serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logger.Error("msg", "HTTP server terminated",
				"component", "http_sink",
				"instance_id", h.id,
				"error", err)
		}
	}()

	go func() {
		select {
		case <-ctx.Done():
			h.shutdown()
		case <-h.done:
		}
	}()

	h.logger.Info("msg", "HTTP server started",
		"component", "http_sink",
		"instance_id", h.id,
		"addr", h.addr)
	return nil
}

// Stop gracefully shuts down the sink
func (h *HTTPSink) Stop() {
	h.logger.Info("msg", "Stopping HTTP sink",
		"component", "http_sink",
		"instance_id", h.id)

	h.shutdown()
	h.wg.Wait()
	h.auth.Close()

	h.logger.Info("msg", "HTTP sink stopped",
		"component", "http_sink",
		"instance_id", h.id,
		"total_processed", h.totalProcessed.Load())
}

// shutdown funnels ctx-cancel and Stop() teardown through a single path.
// Server.Shutdown refuses new streams and waits for the open ones, which end
// once they wrote what is queued, within sink.FlushBound; Server.Close cuts a
// stream stalled past it.
func (h *HTTPSink) shutdown() {
	h.stopOnce.Do(func() {
		if h.server != nil {
			h.flushBy = time.Now().Add(sink.FlushBound(h.writeTimeout))
			ctx, cancel := context.WithDeadline(context.Background(), h.flushBy)
			defer cancel()
			close(h.flush)
			if err := h.server.Shutdown(ctx); err != nil {
				h.server.Close()
			}
		}
		close(h.done)
	})
}

// removeClient unregisters a client; the first caller closes the send queue.
// Broker (stale-session eviction) and stream handler (disconnect) may race here
// safely. The session is the handler's, released when it returns.
func (h *HTTPSink) removeClient(id uint64) {
	h.clientsMu.Lock()
	c, ok := h.clients[id]
	if ok {
		delete(h.clients, id)
		h.clients, h.clientsPeak = sink.Shrunk(h.clients, h.clientsPeak)
	}
	h.clientsMu.Unlock()
	if ok {
		c.send.Close()
	}
}

// brokerLoop fans out transport events to all client queues, non-blocking,
// and evicts clients whose sessions were idle-expired by the session manager,
// found when their queue is full, until flush, which shutdown closes on Stop
// and on context cancellation.
func (h *HTTPSink) brokerLoop() {
	defer h.wg.Done()
	var events []core.TransportEvent
	var payloads [][]byte
	for {
		select {
		case <-h.flush: // first: a select with both ready picks at random
			h.flushInput()
			return
		default:
		}
		select {
		case <-h.flush:
			h.flushInput()
			return
		case <-h.input.Ready():
			events, _ = h.input.Take(events[:0], core.BatchEntries)
			payloads = payloads[:0]
			for i := range events {
				payloads = append(payloads, events[i].Payload)
			}
			clear(events)
			if len(payloads) == 0 {
				continue
			}
			h.lastProcessed.Store(time.Now())

			var stale []uint64
			h.clientsMu.Lock()
			h.totalProcessed.Add(uint64(len(payloads))) // under the lock, so a new stream knows what it missed
			for _, payload := range payloads {
				if n := int(h.config.ReplayLines); len(h.replay) < n {
					h.replay = append(h.replay, payload)
				} else if n > 0 {
					h.replay[h.replayNext] = payload
					h.replayNext = (h.replayNext + 1) % n
				}
			}
			for id, c := range h.clients {
				if c.send.Offer(payloads...) {
					continue
				}
				// Only a stalled reader lets its session expire, and its
				// queue fills. Without write_timeout_ms its write holds the
				// handler and slot for good; registered, the handler has
				// not returned, so its controller is still its own.
				if _, exists := h.proxy.GetSession(c.sessionID); !exists {
					_ = c.rc.SetWriteDeadline(time.Now())
					stale = append(stale, id)
					continue
				}
				h.droppedWrites.Add(uint64(len(payloads)))
			}
			h.clientsMu.Unlock()
			clear(payloads)

			for _, id := range stale {
				h.removeClient(id)
			}
		}
	}
}

// flushInput moves what remains of the input to tail for the streams
func (h *HTTPSink) flushInput() {
	h.tail = sink.Drain(h.input)
	h.totalProcessed.Add(uint64(len(h.tail)))
	close(h.flushed)
}

// handleStream serves one client's SSE stream
func (h *HTTPSink) handleStream(w http.ResponseWriter, r *http.Request) {
	// The slot is taken before the check, so concurrent streams cannot all
	// pass it before one counts
	count := h.activeClients.Add(1)
	if h.config.MaxConnections > 0 && count > h.config.MaxConnections {
		h.activeClients.Add(-1)
		h.rejectedClients.Add(1)
		http.Error(w, "too many clients", http.StatusServiceUnavailable)
		return
	}

	rc := http.NewResponseController(w)
	remote := clientAddr(r)

	meta := map[string]any{
		"type": "http_client",
	}
	if peer := netacl.ContextPeerAddr(r.Context()); peer != "" {
		meta["peer_addr"] = peer
	}
	if r.TLS != nil {
		meta["tls"] = true
		if cn := tlsx.PeerCN(*r.TLS); cn != "" {
			meta["tls_peer_cn"] = cn
		}
	}
	// Set by authMiddleware; absent when auth is disabled
	ident, _ := r.Context().Value(identityKey{}).(authz.Identity)
	ident.Apply(meta)
	sess := h.proxy.CreateSession(remote, meta)

	c := &sseClient{
		send:      core.NewQueue[[]byte](int(h.config.ClientBufferSize)),
		sessionID: sess.ID,
		rc:        rc,
	}
	id := h.nextClientID.Add(1)

	h.logger.Debug("msg", "HTTP client connected",
		"component", "http_sink",
		"remote_addr", remote,
		"session_id", sess.ID,
		"client_id", id,
		"auth_identity", ident.Name,
		"active_clients", count)

	defer func() {
		h.removeClient(id)
		h.proxy.RemoveSession(sess.ID)
		newCount := h.activeClients.Add(-1)
		h.logger.Debug("msg", "HTTP client disconnected",
			"component", "http_sink",
			"remote_addr", remote,
			"session_id", sess.ID,
			"client_id", id,
			"active_clients", newCount)
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	info, _ := json.Marshal(map[string]any{
		"client_id":   strconv.FormatUint(id, 10),
		"session_id":  sess.ID,
		"instance_id": h.id,
		"stream_path": h.config.StreamPath,
		"status_path": h.config.StatusPath,
		"buffer_size": h.config.ClientBufferSize,
	})
	h.armWrite(rc)
	fmt.Fprintf(w, "event: connected\ndata: %s\n\n", info)
	if err := rc.Flush(); err != nil {
		return
	}

	// send frames the payloads, a batch a flush, each under its own write
	// deadline unless armed is false (the flush's one)
	var buf []byte
	send := func(payloads [][]byte, armed bool) (ok bool) {
		buf, ok = sink.Batches(buf, payloads, appendSSE, func(batch []byte, _ int) bool {
			if armed {
				h.armWrite(rc)
			}
			_, err := w.Write(batch)
			return err == nil && rc.Flush() == nil
		})
		return ok
	}

	// Registered only now: a client the broker can queue into before its reader
	// reaches the loop below loses a burst to a buffer nobody is draining. The
	// backlog is taken under the same lock, so it ends where the queue begins,
	// and the backlog event says how many entries before it the stream lacks.
	h.clientsMu.Lock()
	h.clients[id] = c
	h.clientsPeak = max(h.clientsPeak, len(h.clients))
	backlog := slices.Concat(h.replay[h.replayNext:], h.replay[:h.replayNext])
	missed := h.totalProcessed.Load() - uint64(len(h.replay))
	h.clientsMu.Unlock()
	h.armWrite(rc)
	fmt.Fprintf(w, "event: backlog\ndata: {\"replayed\":%d,\"missed\":%d}\n\n", len(backlog), missed)
	if len(backlog) == 0 {
		if rc.Flush() != nil {
			return
		}
	} else if !send(backlog, true) {
		return
	}

	// A stream, busy or quiet, proves its peer is there with a comment each
	// interval. Only the comment refreshes the session the broker evicts on,
	// and it fails on a peer that stopped reading.
	idle := time.NewTicker(h.keepalive)
	defer idle.Stop()

	clientGone := r.Context().Done()
	var payloads [][]byte
	for {
		select {
		case <-c.send.Ready():
			var more bool
			// All that is queued, so the queue has its room back for a burst
			payloads, more = c.send.Take(payloads[:0], 0)
			ok := send(payloads, true)
			clear(payloads)
			if !ok || !more { // a write failed, or the broker evicted (stale session)
				return
			}
		case <-idle.C:
			h.armWrite(rc)
			if _, err := fmt.Fprint(w, ":\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
			h.proxy.UpdateActivity(sess.ID)
		case <-clientGone:
			return
		case <-h.flushed:
			// Nothing more will be queued: write the queue and the tail, then
			// say why the stream ends
			_ = rc.SetWriteDeadline(h.flushBy)
			if queued, _ := c.send.Take(nil, 0); !send(queued, false) || !send(h.tail, false) {
				return
			}
			fmt.Fprintf(w, "event: disconnect\ndata: {\"reason\":\"server_shutdown\"}\n\n")
			rc.Flush()
			return
		}
	}
}

// armWrite bounds the next response write. Without it an SSE write is unbounded
// and a peer that stops reading wedges its handler for as long as it stays open.
func (h *HTTPSink) armWrite(rc *http.ResponseController) {
	if h.writeTimeout > 0 {
		_ = rc.SetWriteDeadline(time.Now().Add(h.writeTimeout))
	}
}

// handleStatus provides a JSON status report
func (h *HTTPSink) handleStatus(w http.ResponseWriter, r *http.Request) {
	denied, limited := h.acl.Refused()
	status := map[string]any{
		"service":     "LogWisp",
		"version":     version.Short(),
		"instance_id": h.id,
		"server": map[string]any{
			"type":               "http",
			"host":               h.config.Host,
			"port":               h.config.Port,
			"tls":                h.tlsConfig != nil,
			"auth":               h.auth.Describe(),
			"acl":                h.acl.Describe(),
			"active_clients":     h.activeClients.Load(),
			"buffer_size":        h.config.BufferSize,
			"client_buffer_size": h.config.ClientBufferSize,
			"max_connections":    h.config.MaxConnections,
			"write_timeout_ms":   h.config.WriteTimeoutMS,
			"replay_lines":       h.config.ReplayLines,
			"uptime_seconds":     int(time.Since(h.startTime).Seconds()),
		},
		"endpoints": map[string]string{
			"stream": h.config.StreamPath,
			"status": h.config.StatusPath,
		},
		"statistics": map[string]any{
			"total_processed":  h.totalProcessed.Load(),
			"dropped_writes":   h.droppedWrites.Load(),
			"rejected_clients": h.rejectedClients.Load(),
			"auth_rejected":    h.auth.Rejected(),
			"acl_denied":       denied,
			"acl_limited":      limited,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// GetStats returns sink statistics
func (h *HTTPSink) GetStats() sink.SinkStats {
	lastProc := h.lastProcessed.Load()
	details := map[string]any{
		"host":               h.config.Host,
		"port":               h.config.Port,
		"buffer_size":        h.config.BufferSize,
		"client_buffer_size": h.config.ClientBufferSize,
		"max_connections":    h.config.MaxConnections,
		"write_timeout_ms":   h.config.WriteTimeoutMS,
		"replay_lines":       h.config.ReplayLines,
		"tls":                h.tlsConfig != nil,
		"dropped_writes":     h.droppedWrites.Load(),
		"rejected_clients":   h.rejectedClients.Load(),
		"endpoints": map[string]string{
			"stream": h.config.StreamPath,
			"status": h.config.StatusPath,
		},
	}
	maps.Copy(details, h.auth.Stats())
	maps.Copy(details, h.acl.Stats())

	return sink.SinkStats{
		ID:                h.id,
		Type:              "http",
		TotalProcessed:    h.totalProcessed.Load(),
		ActiveConnections: h.activeClients.Load(),
		StartTime:         h.startTime,
		LastProcessed:     lastProc,
		Details:           details,
	}
}

// identityKey carries the authorized identity from the middleware to the
// handlers; absent when auth is disabled
type identityKey struct{}

// authMiddleware gates stream and status on the policy: a client
// certificate, a bearer token or, behind a proxy, the session cookie. The
// rejection carries no detail: the status endpoint already exposes host,
// port, and throughput counters, so a refusal should not add the shape of
// the policy on top of that.
func (h *HTTPSink) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident, status, err := h.auth.AuthorizeRequest(r)
		if err != nil {
			h.refusals.Refused("Request rejected by auth policy", func() []any {
				return []any{"remote_addr", clientAddr(r), "path", r.URL.EscapedPath(), "error", err}
			})
			authz.Refuse(w, status)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, ident)))
	})
}

// handleAuth runs one step of a SCRAM login and logs its outcome
func (h *HTTPSink) handleAuth(w http.ResponseWriter, r *http.Request) {
	ident, err := h.auth.ServeAuth(w, r)
	switch {
	case err != nil:
		h.refusals.Refused("Login rejected", func() []any { return []any{"remote_addr", clientAddr(r), "error", err} })
	case ident.Name != "":
		h.logger.Info("msg", "Login accepted",
			"component", "http_sink",
			"instance_id", h.id,
			"remote_addr", clientAddr(r),
			"auth_identity", ident.Name)
	}
}

// exact keeps a path ending in '/' from matching every path beneath it
func exact(p string) string {
	if strings.HasSuffix(p, "/") {
		return p + "{$}"
	}
	return p
}

// streamHeadNotAllowed refuses a body-less read of a stream that is only a body
func streamGETOnly(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", http.MethodGet)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// appendSSE frames a payload per the W3C SSE spec, one data: line per line:
// every break SSE recognises (CRLF, LF and a lone CR) starts another, so no
// payload byte can end a data: line and start an event: or retry: field. One
// trailing break is dropped.
func appendSSE(dst, data []byte) []byte {
	if len(data) > 0 {
		if bytes.HasSuffix(data, []byte("\r\n")) {
			data = data[:len(data)-2]
		} else if data[len(data)-1] == '\n' || data[len(data)-1] == '\r' {
			data = data[:len(data)-1]
		}
		for {
			i := bytes.IndexAny(data, "\r\n")
			if i < 0 {
				dst = append(append(append(dst, "data: "...), data...), '\n')
				break
			}
			dst = append(append(append(dst, "data: "...), data[:i]...), '\n')
			if data[i] == '\r' && i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
			data = data[i+1:]
		}
	}
	return append(dst, '\n')
}
