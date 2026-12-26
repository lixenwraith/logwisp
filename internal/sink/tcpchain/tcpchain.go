package tcpchain

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/authz"
	"github.com/lixenwraith/logwisp/internal/chain"
	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"
	"github.com/lixenwraith/logwisp/internal/tlsx"

	"github.com/lixenwraith/log"
)

func init() {
	if err := plugin.RegisterSink("tcp_chain", NewTCPChainSinkPlugin); err != nil {
		panic(fmt.Sprintf("failed to register tcp_chain sink: %v", err))
	}
}

// TCPChainSink sends the batches of a sink.Sender to a downstream tcp_chain
// source over one lasting connection, a frame each, and reads its answer:
// delivery is at least once a batch
type TCPChainSink struct {
	id      string
	proxy   *session.Proxy
	session *session.Session
	config  *config.TCPChainSinkOptions

	node      string
	addr      string
	network   string
	tlsConfig *tls.Config

	// Authorization: mtls pins the downstream server's identity; scram logs this sink in
	auth *authz.Policy

	sender *sink.Sender
	logger *log.Logger

	// The link is the sender's goroutine's alone
	conn        net.Conn
	reader      *bufio.Reader // the source's answers
	unhook      func() bool   // ends the watch that closes conn at shutdown
	frame       []byte        // a batch's head, reused
	dialTimeout time.Duration
	reqTimeout  time.Duration

	done      chan struct{}
	wg        sync.WaitGroup
	startTime time.Time

	reconnects    atomic.Uint64
	everConnected bool
	connected     atomic.Bool
}

// NewTCPChainSinkPlugin creates a tcp_chain sink through plugin factory
func NewTCPChainSinkPlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (sink.Sink, error) {
	opts, err := config.Decode[config.TCPChainSinkOptions]("sink", "tcp_chain", configMap)
	if err != nil {
		return nil, err
	}
	network, err := core.Network(opts.Host)
	if err != nil {
		return nil, err
	}

	node := opts.Node
	if node == "" {
		if hn, err := os.Hostname(); err == nil {
			node = hn
		} else {
			node = "unknown"
		}
	}

	tlsCfg, err := tlsx.Client(opts.TLS, opts.Host)
	if err != nil {
		return nil, err
	}
	authPolicy, err := authz.New(opts.Auth, tlsCfg, nil, config.Dialer, authz.TCP)
	if err != nil {
		return nil, err
	}
	if authPolicy.Enabled() {
		// Runs after the standard chain and hostname checks, so a server the
		// policy rejects fails the handshake instead of the first write
		tlsCfg.VerifyConnection = authPolicy.VerifyConnection
	}

	t := &TCPChainSink{
		id:          id,
		proxy:       proxy,
		config:      opts,
		node:        node,
		addr:        net.JoinHostPort(opts.Host, strconv.FormatInt(opts.Port, 10)),
		network:     network,
		tlsConfig:   tlsCfg,
		auth:        authPolicy,
		done:        make(chan struct{}),
		logger:      logger,
		dialTimeout: time.Duration(opts.DialTimeoutMS) * time.Millisecond,
		reqTimeout:  time.Duration(opts.RequestTimeoutMS) * time.Millisecond,
	}
	// No interval: what is queued goes at once, and the answer paces the next
	t.sender = &sink.Sender{
		Component:   "tcp_chain_sink",
		Target:      t.addr,
		Node:        node,
		ID:          id,
		Input:       core.NewQueue[core.TransportEvent](int(opts.BufferSize)),
		Logger:      logger,
		Send:        t.send,
		Delivered:   func() { proxy.UpdateActivity(t.session.ID) },
		MaxCount:    opts.MaxBatchCount,
		MaxBytes:    opts.MaxBatchBytes,
		Timeout:     t.reqTimeout,
		BackoffMin:  time.Duration(opts.BackoffMinMS) * time.Millisecond,
		BackoffMax:  time.Duration(opts.BackoffMaxMS) * time.Millisecond,
		Waits:       opts.OnFull == "wait",
		WaitTimeout: time.Duration(opts.WaitTimeoutMS) * time.Millisecond,
	}

	t.session = proxy.CreateSession(
		"tcp_chain://"+t.addr,
		map[string]any{
			"instance_id": id,
			"type":        "tcp_chain",
			"target":      t.addr,
			"node":        node,
		},
	)

	logger.Info("msg", "TCP chain sink initialized",
		"component", "tcp_chain_sink",
		"instance_id", id,
		"target", t.addr,
		"node", node,
		"tls", tlsCfg != nil,
		"mtls", tlsCfg != nil && len(tlsCfg.Certificates) > 0,
		"auth", authPolicy.Describe())
	tlsx.LogWarnings(logger, "tcp_chain_sink", id, opts.TLS, false)
	authPolicy.LogStartup(logger, "tcp_chain_sink", id, false)
	return t, nil
}

// Capabilities returns supported capabilities
func (t *TCPChainSink) Capabilities() []core.Capability {
	caps := []core.Capability{core.CapSessionAware, core.CapConfirm}
	if t.tlsConfig != nil {
		caps = append(caps, core.CapTLS)
	}
	if t.auth.Enabled() {
		caps = append(caps, core.CapAuth) // pins the server, or logs in under scram
	}
	if t.config.OnFull == "wait" {
		caps = append(caps, core.CapBackpressure)
	}
	return caps
}

// Input returns the queue transport events are offered to
func (t *TCPChainSink) Input() *core.Queue[core.TransportEvent] {
	return t.sender.Input
}

// Start launches the sender; the link is made with the first batch, so
// pipeline start does not depend on downstream availability
func (t *TCPChainSink) Start(ctx context.Context) error {
	t.startTime = time.Now()
	t.wg.Go(func() {
		defer t.closeConn()
		t.sender.Run(ctx, t.done)
	})

	t.logger.Info("msg", "TCP chain sink started",
		"component", "tcp_chain_sink",
		"instance_id", t.id,
		"target", t.addr)
	return nil
}

// Stop delivers what is queued within sink.FlushBound, then ends the sender
func (t *TCPChainSink) Stop() {
	t.logger.Info("msg", "Stopping TCP chain sink",
		"component", "tcp_chain_sink",
		"instance_id", t.id)

	close(t.done)
	t.wg.Wait()

	if t.session != nil {
		t.proxy.RemoveSession(t.session.ID)
	}

	processed, _ := t.sender.Processed()
	t.logger.Info("msg", "TCP chain sink stopped",
		"component", "tcp_chain_sink",
		"instance_id", t.id,
		"total_processed", processed)
}

// GetStats returns sink statistics
func (t *TCPChainSink) GetStats() sink.SinkStats {
	var active int64
	if t.connected.Load() {
		active = 1
	}
	details := map[string]any{
		"target":     t.addr,
		"node":       t.node,
		"tls":        t.tlsConfig != nil,
		"connected":  t.connected.Load(),
		"reconnects": t.reconnects.Load(),
	}
	maps.Copy(details, t.sender.Stats())
	maps.Copy(details, t.auth.Stats())

	processed, last := t.sender.Processed()
	return sink.SinkStats{
		ID:                t.id,
		Type:              "tcp_chain",
		TotalProcessed:    processed,
		ActiveConnections: active,
		StartTime:         t.startTime,
		LastProcessed:     last,
		Details:           details,
	}
}

// send writes one batch as a frame and reads the source's answer, within the
// request timeout and no later than until when it is set: the sender's Send.
// A link that fails once it has carried a batch was closed by its source while
// idle, or with it: the batch goes once more, on a new one.
func (t *TCPChainSink) send(ctx context.Context, body []byte, until time.Time) (transient bool, err error) {
	deadline := time.Now().Add(t.reqTimeout)
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	for used := t.conn != nil; ; used = false {
		if t.conn == nil {
			if err := t.connect(ctx, deadline); err != nil {
				return true, err
			}
		}
		answer, err := t.exchange(body, deadline)
		switch {
		case err == nil && answer.Status != 0:
			return chain.Outcome(answer.Status, answer.Error)
		case err == nil: // a refusal the hello could not show, as a scram source's of a sink without
			err = fmt.Errorf("%w: server: %s", authz.ErrRefused, answer.Error)
			t.logger.Warn("msg", "Chain link refused",
				"component", "tcp_chain_sink",
				"target", t.addr,
				"error", err)
		}
		t.closeConn()
		if !used || ctx.Err() != nil || errors.Is(err, authz.ErrRefused) {
			return true, err
		}
	}
}

// exchange is one frame and its answer on the link
func (t *TCPChainSink) exchange(body []byte, deadline time.Time) (answer chain.Answer, err error) {
	t.conn.SetDeadline(deadline)
	t.frame = chain.AppendLine(t.frame[:0], chain.Frame{Bytes: int64(len(body))})
	frame := net.Buffers{t.frame, body} // one write where the link takes both at once
	if _, err = frame.WriteTo(t.conn); err == nil {
		err = chain.ReadLine(t.reader, &answer)
	}
	return answer, err
}

// connect performs a single dial (+ TLS handshake) + hello attempt, by deadline
func (t *TCPChainSink) connect(ctx context.Context, deadline time.Time) error {
	nd := net.Dialer{Timeout: t.dialTimeout, Deadline: deadline}
	if t.config.KeepAlive {
		nd.KeepAliveConfig = net.KeepAliveConfig{
			Enable: true,
			Idle:   time.Duration(t.config.KeepAlivePeriodMS) * time.Millisecond,
		}
	} else {
		nd.KeepAlive = -1 // zero would be Go's default, keep-alive every 15 s
	}

	var conn net.Conn
	var err error
	if t.tlsConfig != nil {
		// nd.Timeout only bounds the TCP connect; tls.Dialer runs the
		// handshake under ctx, so bound dial + handshake together here
		dctx, cancel := context.WithTimeout(ctx, t.dialTimeout+tlsx.HandshakeTimeout)
		td := tls.Dialer{NetDialer: &nd, Config: t.tlsConfig}
		conn, err = td.DialContext(dctx, t.network, t.addr)
		cancel()
	} else {
		conn, err = nd.DialContext(ctx, t.network, t.addr)
	}
	var r *bufio.Reader
	if err == nil {
		if r, err = t.auth.Greet(ctx, conn, t.node, chain.StreamVersion); err != nil {
			conn.Close()
		}
	}
	if err != nil {
		if errors.Is(err, authz.ErrRefused) || errors.As(err, new(*tls.CertificateVerificationError)) {
			// A refusal, or a server failing its CA or pin, is configuration,
			// not weather: show it by default
			t.logger.Warn("msg", "Chain connect refused",
				"component", "tcp_chain_sink",
				"target", t.addr,
				"error", err)
		}
		return err
	}
	// The end of ctx closes the link, cutting short a write or a wait in flight
	t.conn, t.reader, t.unhook = conn, r, context.AfterFunc(ctx, func() { conn.Close() })
	t.connected.Store(true)
	if t.everConnected {
		t.reconnects.Add(1)
	}
	t.everConnected = true

	t.logger.Info("msg", "Chain link established",
		"component", "tcp_chain_sink",
		"target", t.addr,
		"node", t.node,
		"tls", t.tlsConfig != nil)
	return nil
}

// closeConn tears down the current connection (the sender's goroutine only)
func (t *TCPChainSink) closeConn() {
	if t.conn != nil {
		t.unhook()
		t.conn.Close()
		t.conn, t.reader = nil, nil
	}
	t.connected.Store(false)
}
