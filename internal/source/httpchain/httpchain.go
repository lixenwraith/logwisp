package httpchain

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"strconv"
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
	"github.com/lixenwraith/logwisp/internal/source"
	"github.com/lixenwraith/logwisp/internal/tlsx"

	"github.com/lixenwraith/log"
)

func init() {
	if err := plugin.RegisterSource("http_chain", NewHTTPChainSourcePlugin); err != nil {
		panic(fmt.Sprintf("failed to register http_chain source: %v", err))
	}
}

const (
	HTTPChainReadHeaderTimeout     = 10 * time.Second
	HTTPChainServerShutdownTimeout = 2 * time.Second
	// maxSessions bounds the session cache as netacl bounds a table's clients:
	// a session is some 600 bytes for 30 idle minutes, an address is free
	maxSessions = 65536
	// bodiesInFlight is how many bodies of max_body_bytes may be read at once,
	// in bytes read whatever their number: each is held whole until published
	bodiesInFlight = 64
)

var errBusy = errors.New("ingest bodies in flight are over their bound")

// HTTPChainSource accepts NDJSON batches from upstream http_chain sinks
type HTTPChainSource struct {
	id      string
	proxy   *session.Proxy
	config  *config.HTTPChainSourceOptions
	network string

	subscribers []*core.Queue[core.LogEntry]
	server      *http.Server
	logger      *log.Logger
	refusals    *netacl.Reporter

	// TLS
	tlsConfig *tls.Config

	// Authorization
	auth *authz.Policy
	acl  *netacl.Policy

	// Session cache: one session per remote host + authenticated identity
	sessions   map[string]string // key -> sessionID
	sweepAt    int               // len(sessions) at which expired keys are dropped
	swept      time.Time         // when they last were
	sessionsMu sync.Mutex

	mu      sync.RWMutex
	stopped bool // under mu: set before the subscriber queues close
	// publishing makes a batch's check for room and its publishing one step,
	// so batches checked at once cannot each take the room the other counted
	publishing sync.Mutex

	inFlight atomic.Int64 // bytes of the bodies read and not answered yet
	budget   int64        // what inFlight may reach

	asks bool // batches are answered once the sinks that can say have them, see Ask

	startTime        time.Time
	totalEntries     atomic.Uint64
	droppedEntries   atomic.Uint64
	parseErrors      atomic.Uint64
	totalRequests    atomic.Uint64
	rejectedRequests atomic.Uint64
	lastEntryTime    core.AtomicTime
}

func NewHTTPChainSourcePlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (source.Source, error) {
	opts, err := config.Decode[config.HTTPChainSourceOptions]("source", "http_chain", configMap)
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
	refusals := netacl.NewReporter(logger, "http_chain_source", id)
	aclPolicy, err := netacl.New(opts.ACL, opts.Host, netacl.HTTP, refusals)
	if err != nil {
		return nil, err
	}
	authPolicy, err := authz.New(opts.Auth, tlsCfg, aclPolicy, config.ChainListener, authz.HTTP)
	if err != nil {
		return nil, err
	}

	s := &HTTPChainSource{
		id:        id,
		proxy:     proxy,
		config:    opts,
		network:   network,
		sessions:  make(map[string]string),
		logger:    logger,
		refusals:  refusals,
		tlsConfig: tlsCfg,
		auth:      authPolicy,
		acl:       aclPolicy,
		budget:    math.MaxInt64,
	}
	if opts.MaxBodyBytes <= math.MaxInt64/bodiesInFlight {
		s.budget = bodiesInFlight * opts.MaxBodyBytes
	}

	logger.Info("msg", "HTTP chain source initialized",
		"component", "http_chain_source",
		"instance_id", id,
		"host", opts.Host,
		"port", opts.Port,
		"ingest_path", opts.IngestPath,
		"confirm", opts.Confirm,
		"tls", tlsCfg != nil,
		"mtls", tlsCfg != nil && tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert,
		"auth", authPolicy.Describe(),
		"acl", aclPolicy.Describe())
	tlsx.LogWarnings(logger, "http_chain_source", id, opts.TLS, true)
	authPolicy.LogStartup(logger, "http_chain_source", id, opts.TrustNode)
	netacl.WarnOpen(refusals, opts.Host, authPolicy.Enabled(), aclPolicy)
	return s, nil
}

func (s *HTTPChainSource) Capabilities() []core.Capability {
	caps := []core.Capability{core.CapSessionAware, core.CapMultiSession}
	if s.tlsConfig != nil {
		caps = append(caps, core.CapTLS)
	}
	if s.auth.Enabled() {
		caps = append(caps, core.CapAuth) // authorizes peers, not just the CA
	}
	return caps
}

func (s *HTTPChainSource) Subscribe() *core.Queue[core.LogEntry] {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := core.NewQueue[core.LogEntry](int(s.config.BufferSize))
	s.subscribers = append(s.subscribers, q)
	return q
}

// Ask has a batch answered 204 only once the sinks that can say have written or
// delivered it, where confirm is set; else once the pipeline's queue took it
func (s *HTTPChainSource) Ask() { s.asks = s.config.Confirm }

// Start binds the listener and serves the ingest endpoint
func (s *HTTPChainSource) Start() error {
	if err := s.auth.Start(); err != nil {
		return err
	}
	addr := net.JoinHostPort(s.config.Host, strconv.FormatInt(s.config.Port, 10))
	ln, err := core.Listen(context.Background(), &net.ListenConfig{}, s.network, addr)
	if err != nil {
		s.auth.Close()
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	ln = s.acl.Listener(ln)

	mux := http.NewServeMux()
	// Method-scoped pattern: mux answers 405 with Allow header on non-POST
	mux.Handle(http.MethodPost+" "+s.config.IngestPath, s.acl.Requests(http.HandlerFunc(s.handleIngest), nil))
	// Answers 404 unless the policy is scram, whose throttling limits it
	mux.HandleFunc(http.MethodPost+" "+chain.AuthPath, s.handleAuth)

	s.server = &http.Server{
		Handler:           mux,
		ReadTimeout:       time.Duration(s.config.ReadTimeoutMS) * time.Millisecond,
		ReadHeaderTimeout: HTTPChainReadHeaderTimeout,
		ConnContext:       netacl.ConnContext,
		// TLS handshake bounded by min(ReadTimeout, ReadHeaderTimeout)
		ErrorLog: s.refusals.ErrorLog(),
	}
	s.startTime = time.Now()

	serve := s.server.Serve
	if s.tlsConfig != nil {
		s.server.TLSConfig = s.tlsConfig
		serve = func(l net.Listener) error { return s.server.ServeTLS(l, "", "") }
	}

	go func() {
		if err := serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("msg", "HTTP chain server terminated",
				"component", "http_chain_source",
				"instance_id", s.id,
				"error", err)
		}
	}()

	s.logger.Info("msg", "HTTP chain source started",
		"component", "http_chain_source",
		"instance_id", s.id,
		"addr", addr)
	return nil
}

// Stop shuts down the server, sessions, and subscriber queues
func (s *HTTPChainSource) Stop() {
	if s.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), HTTPChainServerShutdownTimeout)
		defer cancel()
		if s.server.Shutdown(ctx) != nil {
			s.server.Close() // a handler still reading a body fails at once
		}
	}
	s.auth.Close()

	s.sessionsMu.Lock()
	for _, id := range s.sessions {
		s.proxy.RemoveSession(id)
	}
	s.sessions = make(map[string]string)
	s.sessionsMu.Unlock()

	s.mu.Lock()
	s.stopped = true
	for _, q := range s.subscribers {
		q.Close()
	}
	s.mu.Unlock()

	s.logger.Info("msg", "HTTP chain source stopped",
		"component", "http_chain_source",
		"instance_id", s.id)
}

func (s *HTTPChainSource) GetStats() source.SourceStats {
	lastEntry := s.lastEntryTime.Load()

	s.sessionsMu.Lock()
	cachedSessions := len(s.sessions)
	s.sessionsMu.Unlock()

	details := map[string]any{
		"host":              s.config.Host,
		"port":              s.config.Port,
		"ingest_path":       s.config.IngestPath,
		"tls":               s.tlsConfig != nil,
		"total_requests":    s.totalRequests.Load(),
		"rejected_requests": s.rejectedRequests.Load(),
		"parse_errors":      s.parseErrors.Load(),
		"cached_sessions":   cachedSessions,
		"trust_node":        s.config.TrustNode,
	}
	maps.Copy(details, s.auth.Stats())
	maps.Copy(details, s.acl.Stats())

	return source.SourceStats{
		ID:             s.id,
		Type:           "http_chain",
		TotalEntries:   s.totalEntries.Load(),
		DroppedEntries: s.droppedEntries.Load(),
		StartTime:      s.startTime,
		LastEntryTime:  lastEntry,
		Details:        details,
	}
}

// handleIngest validates protocol headers and ingests one NDJSON batch.
// Batch acceptance is atomic: entries publish only after a clean full read.
func (s *HTTPChainSource) handleIngest(w http.ResponseWriter, r *http.Request) {
	s.totalRequests.Add(1)

	// Authorize before the body is read: an unauthorized sender should not get
	// to stream max_body_bytes into the process. 401 (log in again) and 403
	// (not allowed) are distinct from the 400 used for protocol errors.
	ident, status, err := s.auth.AuthorizeRequest(r)
	if err != nil {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Request rejected by auth policy", func() []any { return []any{"remote_addr", r.RemoteAddr, "error", err} })
		authz.Refuse(w, status)
		return
	}

	if r.Header.Get(chain.HeaderProtocol) != strconv.Itoa(chain.ProtocolVersion) {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Rejected chain request", func() []any {
			return []any{"remote_addr", r.RemoteAddr, "error", "unsupported protocol version"}
		})
		http.Error(w, "unsupported protocol version", http.StatusBadRequest)
		return
	}

	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}
	declaredNode := r.Header.Get(chain.HeaderNode)
	if err := chain.CheckNode(declaredNode); err != nil {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Rejected chain request", func() []any { return []any{"remote_addr", r.RemoteAddr, "error", err} })
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	connNode, err := s.auth.ResolveNode(declaredNode, remoteHost, s.config.TrustNode, ident)
	if err != nil {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Request rejected by node binding", func() []any {
			return []any{"remote_addr", r.RemoteAddr, "declared_node", declaredNode, "error", err}
		})
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// force relabels every entry, so a sender cannot smuggle a foreign origin
	// through the per-entry node field either
	trustEntryNode := s.auth.TrustsEntryNode(s.config.TrustNode)

	// The batch is held as its body, which max_body_bytes bounds, and decoded
	// as it is published: held decoded, a body of short lines took 100 times
	// its size in entries. The bodies held until they are answered are bounded
	// together, by the bytes read, so that a sender declaring much and sending
	// little holds none of the bound; past it the batch gets 503.
	held := &heldBody{r: http.MaxBytesReader(w, r.Body, s.config.MaxBodyBytes), s: s}
	defer held.release()
	body, err := io.ReadAll(held)
	if errors.Is(err, errBusy) {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Batch refused: "+errBusy.Error(), func() []any {
			return []any{"remote_addr", r.RemoteAddr, "bound_bytes", s.budget}
		})
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	if err == nil {
		for line := range bytes.Lines(body) {
			if len(bytes.TrimSuffix(line, []byte{'\n'})) >= core.MaxLogEntryBytes {
				err = bufio.ErrTooLong
				break
			}
		}
	}
	if err != nil {
		// Transfer error: reject batch without partial ingestion, sender retries
		s.rejectedRequests.Add(1)
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		s.logger.Debug("msg", "Chain batch read failed",
			"component", "http_chain_source",
			"remote_addr", r.RemoteAddr,
			"error", err)
		http.Error(w, "malformed body", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	if s.asks {
		// The body is whole: its deadline would end the request while the sinks write
		http.NewResponseController(w).SetReadDeadline(time.Time{})
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(s.config.ConfirmTimeoutMS)*time.Millisecond)
		defer cancel()
	}
	accepted, receipt, answer, refusal := s.ingest(ctx, body, connNode, trustEntryNode)
	held.release() // the entries are copies: a batch waiting for its answer holds none of the bound
	if refusal == "" && receipt != nil {
		select {
		case delivered := <-answer:
			if !delivered {
				refusal = "a sink could not write it"
			}
		case <-ctx.Done(): // the sink sends it again, so what is not written yet need not be
			receipt.GiveUp()
			refusal = "the sinks did not write it in time"
		}
	}
	if refusal != "" {
		s.rejectedRequests.Add(1)
		s.refusals.Refused("Batch refused: "+refusal, func() []any { return []any{"remote_addr", r.RemoteAddr} })
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	s.proxy.UpdateActivity(s.sessionFor(remoteHost, connNode, netacl.ContextPeerAddr(r.Context()), r.TLS, ident))

	w.Header().Set(chain.HeaderAccepted, strconv.Itoa(accepted))
	w.WriteHeader(http.StatusNoContent)
}

// ingest publishes a batch's entries, or says why it gets a 503, which the sink
// answers by sending it again. Where the source confirms they carry a receipt,
// whose answer comes once all are written or one is lost. Only a batch larger
// than the queue waits for room, until ctx ends, and under no lock.
func (s *HTTPChainSource) ingest(ctx context.Context, body []byte, connNode string, trustEntryNode bool) (accepted int, receipt *core.Receipt, answer <-chan bool, refusal string) {
	// A handler can outlive Stop's bound: past it the queues are closed
	s.mu.RLock()
	stopped, subscribers := s.stopped, s.subscribers
	s.mu.RUnlock()
	if stopped {
		return 0, nil, nil, "the source is stopping"
	}
	lines := bytes.Count(body, []byte{'\n'})
	if len(body) > 0 && body[len(body)-1] != '\n' {
		lines++
	}
	// A batch the pipeline cannot take whole is refused, so the edge holds it.
	// One larger than the queue is taken as it fits: as room comes where its
	// sender hears what became of it, else as much as there is
	waits := s.asks && !fits(subscribers, lines)
	if !waits {
		s.publishing.Lock()
		defer s.publishing.Unlock()
		if !room(subscribers, lines) {
			return 0, nil, nil, "the pipeline is full"
		}
	}
	if s.asks {
		done := make(chan bool, 1)
		answer = done
		// One is this function's, so that no answer comes before all are published
		receipt = core.NewReceipt(new(core.Run), 1, func(delivered bool) { done <- delivered })
		receipt.Until, _ = ctx.Deadline()
		defer receipt.Settle(1, true)
	}
	var entry core.LogEntry
	entries := make([]core.LogEntry, 0, min(lines, core.BatchEntries))
	for line := range bytes.Lines(body) {
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte{'\n'}), []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		if err := chain.DecodeEntry(&entry, line, connNode, trustEntryNode); err != nil {
			// Content error within a clean transfer: skip line, keep batch
			s.parseErrors.Add(1)
			continue
		}
		accepted++
		entry.Receipt = receipt
		if entries = append(entries, entry); len(entries) == core.BatchEntries {
			s.publish(ctx, subscribers, entries, receipt, waits)
			entries = entries[:0]
		}
	}
	s.publish(ctx, subscribers, entries, receipt, waits)
	return accepted, receipt, answer, ""
}

// heldBody reads a batch's body, counting what it reads against the source's
// bound on bodies in flight until release
type heldBody struct {
	r io.Reader
	s *HTTPChainSource
	n int64
}

func (b *heldBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if b.s.inFlight.Add(int64(n)) > b.s.budget {
		return n, errBusy
	}
	return n, err
}

// release frees the body's share of the bound, once
func (b *heldBody) release() {
	b.s.inFlight.Add(-b.n)
	b.n = 0
}

// handleAuth runs one step of a SCRAM login and logs its outcome
func (s *HTTPChainSource) handleAuth(w http.ResponseWriter, r *http.Request) {
	ident, err := s.auth.ServeAuth(w, r)
	switch {
	case err != nil:
		s.refusals.Refused("Login rejected", func() []any { return []any{"remote_addr", r.RemoteAddr, "error", err} })
	case ident.Name != "":
		s.logger.Info("msg", "Login accepted",
			"component", "http_chain_source",
			"instance_id", s.id,
			"remote_addr", r.RemoteAddr,
			"auth_identity", ident.Name)
	}
}

// sessionFor returns the cached session for a remote+identity, recreating
// after idle expiry: two identities sharing an address never share one. The
// node label, the sender's to choose, is not in the key, so spinning it makes
// no sessions: the session shows its first, each entry keeps its own. Past
// maxSessions a new sender gets none, "": its batches are ingested without.
func (s *HTTPChainSource) sessionFor(remoteHost, node, peer string, cs *tls.ConnectionState, ident authz.Identity) string {
	key := remoteHost + "|" + ident.Name
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()

	if id, ok := s.sessions[key]; ok {
		if _, exists := s.proxy.GetSession(id); exists {
			return id
		}
	}
	// The manager expires idle sessions, not this map's keys: a rebuild when
	// the map has doubled drops theirs, the map's grown capacity too. A full
	// map is rebuilt a minute apart, as each rebuild walks it all.
	if n := len(s.sessions); n >= s.sweepAt || n >= maxSessions && time.Since(s.swept) > time.Minute {
		live := make(map[string]string, len(s.sessions)/2)
		for k, id := range s.sessions {
			if _, exists := s.proxy.GetSession(id); exists {
				live[k] = id
			}
		}
		s.sessions, s.sweepAt, s.swept = live, 2*len(live)+64, time.Now()
	}
	if _, known := s.sessions[key]; !known && len(s.sessions) >= maxSessions {
		return ""
	}
	meta := map[string]any{
		"type": "http_chain",
		"node": node,
	}
	if peer != "" {
		meta["peer_addr"] = peer
	}
	if cs != nil {
		meta["tls"] = true
		if cn := tlsx.PeerCN(*cs); cn != "" {
			meta["tls_peer_cn"] = cn
		}
	}
	ident.Apply(meta)
	sess := s.proxy.CreateSession(remoteHost, meta)
	s.sessions[key] = sess.ID
	return sess.ID
}

// room reports whether every queue takes n entries more, or could never hold
// them; the source's publishing is locked
func room(subscribers []*core.Queue[core.LogEntry], n int) bool {
	for _, q := range subscribers {
		if free := q.Limit() - q.Len(); free < n && n <= q.Limit() {
			return false
		}
	}
	return true
}

// fits reports whether every queue could hold n entries at once
func fits(subscribers []*core.Queue[core.LogEntry], n int) bool {
	for _, q := range subscribers {
		if n > q.Limit() {
			return false
		}
	}
	return true
}

// publish queues entries for all subscribers. What finds no room is dropped
// and counted, or, with a receipt, lost; waits has it wait for room until ctx
// ends first.
func (s *HTTPChainSource) publish(ctx context.Context, subscribers []*core.Queue[core.LogEntry], entries []core.LogEntry, receipt *core.Receipt, waits bool) {
	if len(entries) == 0 {
		return
	}
	s.totalEntries.Add(uint64(len(entries)))
	s.lastEntryTime.Store(entries[len(entries)-1].Time)

	receipt.Add(len(entries) * len(subscribers))
	for _, q := range subscribers {
		taken := false
		switch {
		case receipt.Lost():
		case waits:
			taken = q.Put(ctx.Done(), entries...)
		default:
			taken = q.Offer(entries...)
		}
		switch {
		case taken:
		case receipt != nil:
			receipt.Settle(len(entries), false)
		default:
			s.droppedEntries.Add(uint64(len(entries)))
		}
	}
}
