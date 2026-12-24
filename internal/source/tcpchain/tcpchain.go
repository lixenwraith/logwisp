package tcpchain

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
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
	if err := plugin.RegisterSource("tcp_chain", NewTCPChainSourcePlugin); err != nil {
		panic(fmt.Sprintf("failed to register tcp_chain source: %v", err))
	}
}

// TCPChainSource accepts connections from upstream tcp_chain sinks and ingests NDJSON entries
type TCPChainSource struct {
	id      string
	proxy   *session.Proxy
	config  *config.TCPChainSourceOptions
	network string

	subscribers []*core.Queue[core.LogEntry]
	listener    net.Listener
	conns       map[net.Conn]struct{}
	logger      *log.Logger
	refusals    *netacl.Reporter

	// TLS
	tlsConfig          *tls.Config
	tlsHandshakeErrors atomic.Uint64

	// Authorization
	auth *authz.Policy
	acl  *netacl.Policy

	mu     sync.RWMutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	startTime      time.Time
	totalEntries   atomic.Uint64
	droppedEntries atomic.Uint64
	parseErrors    atomic.Uint64
	rejectedConns  atomic.Uint64
	activeConns    atomic.Int64
	lastEntryTime  core.AtomicTime
}

// NewTCPChainSourcePlugin creates a tcp_chain source through plugin factory
func NewTCPChainSourcePlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (source.Source, error) {
	opts, err := config.Decode[config.TCPChainSourceOptions]("source", "tcp_chain", configMap)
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
	refusals := netacl.NewReporter(logger, "tcp_chain_source", id)
	aclPolicy, err := netacl.New(opts.ACL, opts.Host, netacl.TCP, refusals)
	if err != nil {
		return nil, err
	}
	authPolicy, err := authz.New(opts.Auth, tlsCfg, aclPolicy, config.ChainListener, authz.TCP)
	if err != nil {
		return nil, err
	}

	s := &TCPChainSource{
		id:        id,
		proxy:     proxy,
		config:    opts,
		network:   network,
		conns:     make(map[net.Conn]struct{}),
		logger:    logger,
		refusals:  refusals,
		tlsConfig: tlsCfg,
		auth:      authPolicy,
		acl:       aclPolicy,
	}

	logger.Info("msg", "TCP chain source initialized",
		"component", "tcp_chain_source",
		"instance_id", id,
		"host", opts.Host,
		"port", opts.Port,
		"tls", tlsCfg != nil,
		"mtls", tlsCfg != nil && tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert,
		"auth", authPolicy.Describe(),
		"acl", aclPolicy.Describe())
	tlsx.LogWarnings(logger, "tcp_chain_source", id, opts.TLS, true)
	authPolicy.LogStartup(logger, "tcp_chain_source", id, opts.TrustNode)
	netacl.WarnOpen(refusals, opts.Host, authPolicy.Enabled(), aclPolicy)
	return s, nil
}

// Capabilities returns supported capabilities
func (s *TCPChainSource) Capabilities() []core.Capability {
	caps := []core.Capability{core.CapSessionAware, core.CapMultiSession}
	if s.tlsConfig != nil {
		caps = append(caps, core.CapTLS)
	}
	if s.auth.Enabled() {
		caps = append(caps, core.CapAuth) // authorizes peers, not just the CA
	}
	return caps
}

// Subscribe returns a queue the source publishes its entries to
func (s *TCPChainSource) Subscribe() *core.Queue[core.LogEntry] {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := core.NewQueue[core.LogEntry](int(s.config.BufferSize))
	s.subscribers = append(s.subscribers, q)
	return q
}

// Start binds the listener and begins accepting connections
func (s *TCPChainSource) Start() error {
	if err := s.auth.Start(); err != nil {
		return err
	}
	addr := net.JoinHostPort(s.config.Host, strconv.FormatInt(s.config.Port, 10))
	// TLS-wrapped when configured; handshake runs explicitly in handleConn
	// under tlsx.HandshakeTimeout, pre-hello.
	ln, err := core.Listen(context.Background(), &net.ListenConfig{}, s.network, addr)
	if err != nil {
		s.auth.Close()
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	ln = s.acl.Listener(ln)
	if s.tlsConfig != nil {
		ln = tls.NewListener(ln, s.tlsConfig)
	}
	s.listener = ln
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.startTime = time.Now()

	s.wg.Add(1)
	go s.acceptLoop()

	s.logger.Info("msg", "TCP chain source started",
		"component", "tcp_chain_source",
		"instance_id", s.id,
		"addr", addr)
	return nil
}

// Stop closes the listener, all connections, and subscriber queues
func (s *TCPChainSource) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.listener != nil {
		s.listener.Close()
	}

	s.mu.Lock()
	for conn := range s.conns {
		conn.Close() // unblocks per-connection reads
	}
	s.mu.Unlock()

	s.wg.Wait()
	s.auth.Close()

	s.mu.Lock()
	for _, q := range s.subscribers {
		q.Close()
	}
	s.mu.Unlock()

	s.logger.Info("msg", "TCP chain source stopped",
		"component", "tcp_chain_source",
		"instance_id", s.id)
}

// GetStats returns the source's statistics
func (s *TCPChainSource) GetStats() source.SourceStats {
	lastEntry := s.lastEntryTime.Load()
	details := map[string]any{
		"host":                 s.config.Host,
		"port":                 s.config.Port,
		"tls":                  s.tlsConfig != nil,
		"tls_handshake_errors": s.tlsHandshakeErrors.Load(),
		"active_connections":   s.activeConns.Load(),
		"rejected_conns":       s.rejectedConns.Load(),
		"parse_errors":         s.parseErrors.Load(),
		"trust_node":           s.config.TrustNode,
	}
	maps.Copy(details, s.auth.Stats())
	maps.Copy(details, s.acl.Stats())

	return source.SourceStats{
		ID:             s.id,
		Type:           "tcp_chain",
		TotalEntries:   s.totalEntries.Load(),
		DroppedEntries: s.droppedEntries.Load(),
		StartTime:      s.startTime,
		LastEntryTime:  lastEntry,
		Details:        details,
	}
}

// acceptLoop accepts upstream connections until listener close
func (s *TCPChainSource) acceptLoop() {
	defer s.wg.Done()
	var delay time.Duration
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.ctx.Err() != nil {
				return
			}
			// EMFILE and the like persist: an immediate retry spins
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			s.logger.Warn("msg", "Accept error",
				"component", "tcp_chain_source",
				"error", err,
				"retry_in", delay)
			select {
			case <-time.After(delay):
			case <-s.ctx.Done():
				return
			}
			continue
		}
		delay = 0

		// The slot is taken before the check, so a burst cannot pass it while
		// no handleConn has run
		if n := s.activeConns.Add(1); s.config.MaxConnections > 0 && n > s.config.MaxConnections {
			s.activeConns.Add(-1)
			s.rejectedConns.Add(1)
			conn.Close()
			continue
		}

		s.mu.Lock()
		if s.ctx.Err() != nil { // Stop has swept conns: this one would outlive it
			s.mu.Unlock()
			s.activeConns.Add(-1)
			conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

// handleConn validates the hello preamble, then streams entries until EOF/error
func (s *TCPChainSource) handleConn(conn net.Conn) {
	defer s.wg.Done()
	remote := conn.RemoteAddr().String()

	var sessID string
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		if sessID != "" {
			s.proxy.RemoveSession(sessID)
		}
		s.activeConns.Add(-1)
	}()

	var tlsState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		hctx, cancel := context.WithTimeout(s.ctx, tlsx.HandshakeTimeout)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			s.tlsHandshakeErrors.Add(1)
			s.refusals.Refused("TLS handshake failed", func() []any { return []any{"remote_addr", remote, "error", err} })
			return // deferred cleanup closes conn
		}
		cs := tc.ConnectionState()
		tlsState = &cs
	}

	// Certificates are checked before the hello is read; under scram the hello
	// carries the exchange. Nothing is acknowledged until node binding agrees.
	adm, err := s.auth.Admit(conn, tlsState, true, time.Duration(s.config.HelloTimeoutMS)*time.Millisecond)
	if err != nil {
		msg := "Rejected chain connection"
		if errors.Is(err, authz.ErrRefused) {
			s.rejectedConns.Add(1)
			msg = "Connection rejected by auth policy"
		}
		s.refusals.Refused(msg, func() []any { return []any{"remote_addr", remote, "error", err} })
		return
	}
	ident := adm.Identity

	fallbackNode := remote
	if host, _, splitErr := net.SplitHostPort(remote); splitErr == nil {
		fallbackNode = host
	}
	connNode, err := s.auth.ResolveNode(adm.Hello.Node, fallbackNode, s.config.TrustNode, ident)
	if err != nil {
		s.rejectedConns.Add(1)
		adm.Reject("node label rejected")
		s.refusals.Refused("Connection rejected by node binding", func() []any {
			return []any{"remote_addr", remote, "declared_node", adm.Hello.Node, "error", err}
		})
		return
	}
	if err := adm.Accept(); err != nil {
		return
	}
	// force relabels every entry, so an edge cannot smuggle a foreign origin
	// through the per-entry node field either
	trustEntryNode := s.auth.TrustsEntryNode(s.config.TrustNode)

	meta := map[string]any{
		"type": "tcp_chain",
		"node": connNode,
	}
	if peer := netacl.PeerAddr(conn); peer != "" {
		meta["peer_addr"] = peer
	}
	if tlsState != nil {
		meta["tls"] = true
		if cn := tlsx.PeerCN(*tlsState); cn != "" {
			meta["tls_peer_cn"] = cn
		}
	}
	ident.Apply(meta)
	sess := s.proxy.CreateSession(remote, meta)
	sessID = sess.ID

	s.logger.Info("msg", "Chain connection established",
		"component", "tcp_chain_source",
		"remote_addr", remote,
		"node", connNode,
		"auth_identity", ident.Name)

	// The deadline, the session's activity and the hand-over go per read, not
	// per line: a burst costs one of each, a link idles only while nothing
	// arrives, and the lines of a read are published before the next is awaited
	var batch []core.LogEntry
	flush := func() {
		if len(batch) > 0 {
			s.publish(batch)
			clear(batch)
			batch = batch[:0]
		}
	}
	defer flush()
	idle := time.Duration(s.config.ReadTimeoutMS) * time.Millisecond
	scanner := bufio.NewScanner(readFunc(func(p []byte) (int, error) {
		flush()
		if idle > 0 {
			conn.SetReadDeadline(time.Now().Add(idle))
		}
		n, err := adm.Reader.Read(p)
		if n > 0 {
			s.proxy.UpdateActivity(sessID)
		}
		return n, err
	}))
	// A line past MaxLogEntryBytes ends the link, as the scanner cannot go on
	// after ErrTooLong. Its buffer grows from 4 KiB only for a longer line.
	scanner.Buffer(nil, core.MaxLogEntryBytes)
	var entry core.LogEntry
	for {
		if !scanner.Scan() {
			if err := scanner.Err(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.logger.Debug("msg", "Chain read terminated",
					"component", "tcp_chain_source",
					"remote_addr", remote,
					"error", err)
			}
			return
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		if err := chain.DecodeEntry(&entry, line, connNode, trustEntryNode); err != nil {
			s.parseErrors.Add(1)
			s.logger.Debug("msg", "Dropped malformed chain entry",
				"component", "tcp_chain_source",
				"error", err)
			continue
		}
		if batch = append(batch, entry); len(batch) == core.BatchEntries {
			flush()
		}
	}
}

// readFunc is a Read method from a function
type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

// publish waits for every subscriber until Stop: a full pipeline stalls the
// link, TCP carries the wait back to the sink, which holds its line, and the
// edge counts what it cannot hold. Stop waits for the links before it closes
// the subscriptions, so no send outlives them.
func (s *TCPChainSource) publish(entries []core.LogEntry) {
	s.mu.RLock()
	subscribers := s.subscribers
	s.mu.RUnlock()

	s.totalEntries.Add(uint64(len(entries)))
	s.lastEntryTime.Store(entries[len(entries)-1].Time)

	for _, q := range subscribers {
		if !q.Put(s.ctx.Done(), entries...) {
			s.droppedEntries.Add(uint64(len(entries)))
		}
	}
}
