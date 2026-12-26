package httpchain

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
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
	if err := plugin.RegisterSink("http_chain", NewHTTPChainSinkPlugin); err != nil {
		panic(fmt.Sprintf("failed to register http_chain sink: %v", err))
	}
}

const (
	maxResponseDrain = 64 * 1024
)

// HTTPChainSink posts the batches of a sink.Sender to a downstream http_chain
// source: delivery is at least once a batch
type HTTPChainSink struct {
	id      string
	proxy   *session.Proxy
	session *session.Session
	config  *config.HTTPChainSinkOptions

	node    string
	baseURL string // scheme://host:port, where /auth lives
	url     string

	tlsEnabled bool
	mtls       bool

	// Authorization: mtls pins the downstream server's identity; scram logs this sink in
	auth *authz.Policy

	client *http.Client
	sender *sink.Sender
	logger *log.Logger

	reqTimeout time.Duration
	done       chan struct{}
	wg         sync.WaitGroup
	startTime  time.Time
}

// NewHTTPChainSinkPlugin creates an http_chain sink through plugin factory
func NewHTTPChainSinkPlugin(
	id string,
	configMap map[string]any,
	logger *log.Logger,
	proxy *session.Proxy,
) (sink.Sink, error) {
	opts, err := config.Decode[config.HTTPChainSinkOptions]("sink", "http_chain", configMap)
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
	authPolicy, err := authz.New(opts.Auth, tlsCfg, nil, config.Dialer, authz.HTTP)
	if err != nil {
		return nil, err
	}
	if authPolicy.Enabled() {
		// Runs after the standard chain and hostname checks, so a server the
		// policy rejects fails the handshake instead of the first request
		tlsCfg.VerifyConnection = authPolicy.VerifyConnection
	}

	addr := net.JoinHostPort(opts.Host, strconv.FormatInt(opts.Port, 10))

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			d := net.Dialer{}
			return d.DialContext(ctx, network, address)
		},
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		TLSClientConfig:     tlsCfg, // nil = plaintext
		TLSHandshakeTimeout: tlsx.HandshakeTimeout,
		// h2 stays off: custom DialContext disables auto-ALPN and batched
		// NDJSON POSTs gain nothing from it
	}

	base := url.URL{Scheme: "http", Host: addr} // escapes an IPv6 zone
	if tlsCfg != nil {
		base.Scheme = "https"
	}

	t := &HTTPChainSink{
		id:         id,
		proxy:      proxy,
		config:     opts,
		node:       node,
		tlsEnabled: tlsCfg != nil,
		mtls:       tlsCfg != nil && len(tlsCfg.Certificates) > 0,
		auth:       authPolicy,
		baseURL:    base.String(),
		url:        base.String() + opts.IngestPath,
		// A redirect would resend the batch, even from https to plaintext http
		client: &http.Client{
			Transport:     transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		done:       make(chan struct{}),
		logger:     logger,
		reqTimeout: time.Duration(opts.RequestTimeoutMS) * time.Millisecond,
	}
	t.sender = &sink.Sender{
		Component:   "http_chain_sink",
		Target:      t.url,
		Node:        node,
		ID:          id,
		Input:       core.NewQueue[core.TransportEvent](int(opts.BufferSize)),
		Logger:      logger,
		Send:        t.post,
		Delivered:   func() { proxy.UpdateActivity(t.session.ID) },
		MaxCount:    opts.MaxBatchCount,
		MaxBytes:    opts.MaxBatchBytes,
		Interval:    time.Duration(opts.FlushIntervalMS) * time.Millisecond,
		Timeout:     t.reqTimeout,
		BackoffMin:  time.Duration(opts.BackoffMinMS) * time.Millisecond,
		BackoffMax:  time.Duration(opts.BackoffMaxMS) * time.Millisecond,
		Waits:       opts.OnFull == "wait",
		WaitTimeout: time.Duration(opts.WaitTimeoutMS) * time.Millisecond,
	}

	t.session = proxy.CreateSession(
		"http_chain://"+addr,
		map[string]any{
			"instance_id": id,
			"type":        "http_chain",
			"target":      t.url,
			"node":        node,
		},
	)

	logger.Info("msg", "HTTP chain sink initialized",
		"component", "http_chain_sink",
		"instance_id", id,
		"target", t.url,
		"node", node,
		"tls", t.tlsEnabled,
		"mtls", t.mtls,
		"auth", authPolicy.Describe())
	tlsx.LogWarnings(logger, "http_chain_sink", id, opts.TLS, false)
	authPolicy.LogStartup(logger, "http_chain_sink", id, false)
	return t, nil
}

// Capabilities returns supported capabilities
func (t *HTTPChainSink) Capabilities() []core.Capability {
	caps := []core.Capability{core.CapSessionAware, core.CapConfirm}
	if t.tlsEnabled {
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
func (t *HTTPChainSink) Input() *core.Queue[core.TransportEvent] {
	return t.sender.Input
}

// Start launches the sender; downstream availability is not required
func (t *HTTPChainSink) Start(ctx context.Context) error {
	t.startTime = time.Now()
	t.wg.Go(func() { t.sender.Run(ctx, t.done) })

	t.logger.Info("msg", "HTTP chain sink started",
		"component", "http_chain_sink",
		"instance_id", t.id,
		"target", t.url)
	return nil
}

// Stop delivers what is queued and batched within sink.FlushBound, then ends
// the sender
func (t *HTTPChainSink) Stop() {
	t.logger.Info("msg", "Stopping HTTP chain sink",
		"component", "http_chain_sink",
		"instance_id", t.id)

	close(t.done)
	t.wg.Wait()
	t.client.CloseIdleConnections()

	if t.session != nil {
		t.proxy.RemoveSession(t.session.ID)
	}

	processed, _ := t.sender.Processed()
	t.logger.Info("msg", "HTTP chain sink stopped",
		"component", "http_chain_sink",
		"instance_id", t.id,
		"total_processed", processed)
}

// GetStats returns sink statistics
func (t *HTTPChainSink) GetStats() sink.SinkStats {
	details := map[string]any{
		"target": t.url,
		"node":   t.node,
		"tls":    t.tlsEnabled,
	}
	maps.Copy(details, t.sender.Stats())
	maps.Copy(details, t.auth.Stats())

	processed, last := t.sender.Processed()
	return sink.SinkStats{
		ID:             t.id,
		Type:           "http_chain",
		TotalProcessed: processed,
		StartTime:      t.startTime,
		LastProcessed:  last,
		Details:        details,
	}
}

// post sends one NDJSON batch, within the request timeout and no later than
// until when it is set: the sender's Send
func (t *HTTPChainSink) post(ctx context.Context, body []byte, until time.Time) (transient bool, err error) {
	deadline := time.Now().Add(t.reqTimeout)
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	reqCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, t.url, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", chain.ContentTypeNDJSON)
	req.Header.Set(chain.HeaderProtocol, strconv.Itoa(chain.ProtocolVersion))
	req.Header.Set(chain.HeaderNode, t.node)
	// Under scram: log in when no token is held; every failure is transient,
	// so the batch waits under backoff rather than being dropped
	if err := t.auth.Prepare(reqCtx, t.client, t.baseURL, req); err != nil {
		return true, err
	}

	resp, err := t.client.Do(req)
	if err != nil {
		if t.auth.Invalidate(0, err) { // another server certificate
			err = fmt.Errorf("%w: %w", sink.ErrLogin, err)
		}
		return true, err
	}
	defer resp.Body.Close()
	// Drain for connection reuse, bounded so a hostile peer cannot stream forever
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))

	if t.auth.Invalidate(resp.StatusCode, nil) {
		// Token expired or the source reloaded; the retry logs in again
		return true, fmt.Errorf("%w: status %s", sink.ErrLogin, resp.Status)
	}
	return chain.Outcome(resp.StatusCode, http.StatusText(resp.StatusCode))
}
