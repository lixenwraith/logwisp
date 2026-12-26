package tcpchain

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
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

// A frame's body arrives within frameTimeout of its head, and its answer is
// written within answerTimeout: a peer that stalls holds a link no longer
const (
	frameTimeout  = 30 * time.Second
	answerTimeout = 5 * time.Second
)

func init() {
	if err := plugin.RegisterSource("tcp_chain", NewTCPChainSourcePlugin); err != nil {
		panic(fmt.Sprintf("failed to register tcp_chain source: %v", err))
	}
}

// TCPChainSource accepts connections from upstream tcp_chain sinks, and takes
// the batches each sends as frames, answering every one
type TCPChainSource struct {
	id      string
	proxy   *session.Proxy
	config  *config.TCPChainSourceOptions
	network string

	listener net.Listener
	conns    map[net.Conn]struct{}
	logger   *log.Logger
	refusals *netacl.Reporter

	// TLS
	tlsConfig          *tls.Config
	tlsHandshakeErrors atomic.Uint64

	// Authorization
	auth *authz.Policy
	acl  *netacl.Policy

	recv *source.Receiver // the batches' way into the pipeline

	mu     sync.RWMutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	startTime       time.Time
	rejectedConns   atomic.Uint64
	rejectedBatches atomic.Uint64
	activeConns     atomic.Int64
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
		recv: &source.Receiver{
			ConfirmTimeout: time.Duration(opts.ConfirmTimeoutMS) * time.Millisecond,
			MaxBody:        opts.MaxBodyBytes,
		},
	}

	logger.Info("msg", "TCP chain source initialized",
		"component", "tcp_chain_source",
		"instance_id", id,
		"host", opts.Host,
		"port", opts.Port,
		"confirm", opts.Confirm,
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
	return s.recv.Subscribe(int(s.config.BufferSize))
}

// Ask has a batch answered once the sink it waits for has it
func (s *TCPChainSource) Ask() { s.recv.Ask() }

// Confirms is the sink whose answer a batch waits for, "" for the pipeline's
// one, and whether the source confirms at all
func (s *TCPChainSource) Confirms() (sink string, confirms bool) {
	return s.config.ConfirmSink, s.config.Confirm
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
	s.recv.Stop()

	s.logger.Info("msg", "TCP chain source stopped",
		"component", "tcp_chain_source",
		"instance_id", s.id)
}

// GetStats returns the source's statistics
func (s *TCPChainSource) GetStats() source.SourceStats {
	entries, dropped, parseErrors := s.recv.Counts()
	details := map[string]any{
		"host":                 s.config.Host,
		"port":                 s.config.Port,
		"tls":                  s.tlsConfig != nil,
		"tls_handshake_errors": s.tlsHandshakeErrors.Load(),
		"active_connections":   s.activeConns.Load(),
		"rejected_conns":       s.rejectedConns.Load(),
		"rejected_batches":     s.rejectedBatches.Load(),
		"parse_errors":         parseErrors,
		"trust_node":           s.config.TrustNode,
	}
	maps.Copy(details, s.auth.Stats())
	maps.Copy(details, s.acl.Stats())

	return source.SourceStats{
		ID:             s.id,
		Type:           "tcp_chain",
		TotalEntries:   entries,
		DroppedEntries: dropped,
		StartTime:      s.startTime,
		LastEntryTime:  s.recv.Last(),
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

	// A frame at a time: its head, its body, the answer. The link idles only
	// between frames.
	idle := time.Duration(s.config.ReadTimeoutMS) * time.Millisecond
	var line []byte
	for {
		conn.SetReadDeadline(time.Time{})
		if idle > 0 {
			conn.SetReadDeadline(time.Now().Add(idle))
		}
		var frame chain.Frame
		if err := chain.ReadLine(adm.Reader, &frame); err != nil {
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				s.logger.Debug("msg", "Chain read terminated",
					"component", "tcp_chain_source",
					"remote_addr", remote,
					"error", err)
			}
			return
		}
		s.proxy.UpdateActivity(sessID)
		answer, more := s.take(conn, adm.Reader, frame, connNode, trustEntryNode, remote)
		if answer.Status == 0 {
			return
		}
		line = chain.AppendLine(line[:0], answer)
		conn.SetWriteDeadline(time.Now().Add(answerTimeout))
		if _, err := conn.Write(line); err != nil || !more {
			return
		}
	}
}

// take reads a frame's body and queues it, and answers as the HTTP mapping's
// statuses mean; more is false where the link cannot go on, its bytes unread.
// No status is a link that broke.
func (s *TCPChainSource) take(conn net.Conn, r io.Reader, frame chain.Frame, connNode string, trustEntryNode bool, remote string) (answer chain.Answer, more bool) {
	refuse := func(status int, reason string) chain.Answer {
		s.rejectedBatches.Add(1)
		s.refusals.Refused("Batch refused: "+reason, func() []any { return []any{"remote_addr", remote} })
		return chain.Answer{Status: status, Error: reason}
	}
	if frame.Bytes < 0 || frame.Bytes > s.config.MaxBodyBytes {
		return refuse(http.StatusRequestEntityTooLarge, "body too large"), false
	}
	// Held as its body until it is queued, and bounded with the others' by the
	// bytes read, as the HTTP mapping's
	conn.SetReadDeadline(time.Now().Add(frameTimeout))
	held := s.recv.Body(io.LimitReader(r, frame.Bytes))
	defer held.Release()
	body, err := io.ReadAll(held)
	switch {
	case errors.Is(err, source.ErrBusy):
		return refuse(http.StatusServiceUnavailable, source.ErrBusy.Error()), false
	case err != nil || int64(len(body)) != frame.Bytes:
		return chain.Answer{}, false
	case source.TooLong(body):
		return refuse(http.StatusBadRequest, "malformed body"), true
	}
	ctx, cancel := s.recv.Deadline(s.ctx)
	defer cancel()
	accepted, pending, refusal := s.recv.Queue(ctx, body, connNode, trustEntryNode)
	held.Release() // the entries are copies: a batch waiting for its answer holds none of the bound
	if refusal == "" {
		refusal = pending.Wait(ctx)
	}
	if refusal != "" {
		return refuse(http.StatusServiceUnavailable, refusal), true
	}
	return chain.Answer{Status: http.StatusNoContent, Accepted: accepted}, true
}
