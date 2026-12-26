package httpchain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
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
	if err := plugin.RegisterSink("http_chain", NewHTTPChainSinkPlugin); err != nil {
		panic(fmt.Sprintf("failed to register http_chain sink: %v", err))
	}
}

const (
	maxResponseDrain = 64 * 1024
)

// errToken marks a failure that a new login mends: the source refused the token,
// or shows another certificate than the one its login was bound to
var errToken = errors.New("login no longer valid")

// share is how many of a batch's entries carry a receipt
type share struct {
	receipt *core.Receipt
	n       int
}

// HTTPChainSink batches structured entries and posts NDJSON to a downstream
// http_chain source. Delivery is at-least-once per batch.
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
	input  *core.Queue[core.TransportEvent]
	logger *log.Logger

	// Batch state owned exclusively by run loop goroutine
	batch      []byte
	batchCount int64
	shares     []share   // the batch's entries whose source asks after them
	urgent     bool      // a peer waits for the batch's entries, which go alone
	refusals   int       // tries in a row that failed a batch a peer waits for
	retryAt    time.Time // when the next of those is tried: a source that fails is not asked each time
	enc        *chain.Encoder

	reqTimeout time.Duration
	done       chan struct{}
	wg         sync.WaitGroup
	startTime  time.Time

	totalProcessed atomic.Uint64
	batchesSent    atomic.Uint64
	requestErrors  atomic.Uint64
	droppedBatches atomic.Uint64
	synthesized    atomic.Uint64
	oversized      atomic.Uint64 // entries whose line a chain source would refuse
	lastProcessed  core.AtomicTime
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
		input:      core.NewQueue[core.TransportEvent](int(opts.BufferSize)),
		done:       make(chan struct{}),
		logger:     logger,
		reqTimeout: time.Duration(opts.RequestTimeoutMS) * time.Millisecond,
		enc:        chain.NewEncoder(),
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
	return t.input
}

// Start launches the batching loop; downstream availability is not required
func (t *HTTPChainSink) Start(ctx context.Context) error {
	t.startTime = time.Now()
	t.wg.Add(1)
	go t.runLoop(ctx)

	t.logger.Info("msg", "HTTP chain sink started",
		"component", "http_chain_sink",
		"instance_id", t.id,
		"target", t.url)
	return nil
}

// Stop delivers what is queued and batched within sink.FlushBound, then ends
// the loop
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

	t.logger.Info("msg", "HTTP chain sink stopped",
		"component", "http_chain_sink",
		"instance_id", t.id,
		"total_processed", t.totalProcessed.Load())
}

// GetStats returns sink statistics
func (t *HTTPChainSink) GetStats() sink.SinkStats {
	lastProc := t.lastProcessed.Load()
	details := map[string]any{
		"target":          t.url,
		"node":            t.node,
		"tls":             t.tlsEnabled,
		"batches_sent":    t.batchesSent.Load(),
		"request_errors":  t.requestErrors.Load(),
		"dropped_batches": t.droppedBatches.Load(),
		"synthesized":     t.synthesized.Load(),
		"oversized":       t.oversized.Load(),
	}
	maps.Copy(details, t.auth.Stats())

	return sink.SinkStats{
		ID:             t.id,
		Type:           "http_chain",
		TotalProcessed: t.totalProcessed.Load(),
		StartTime:      t.startTime,
		LastProcessed:  lastProc,
		Details:        details,
	}
}

// runLoop batches events and flushes on size or interval
func (t *HTTPChainSink) runLoop(ctx context.Context) {
	defer t.wg.Done()

	// Stop leaves sink.FlushBound to deliver the queue and the batch, so a
	// finite input arrives whole; a request or backoff in flight then ends,
	// and every later flush drops its batch at once
	ctx, cancel := sink.FlushContext(ctx, t.done, t.reqTimeout)
	defer cancel()

	ticker := time.NewTicker(time.Duration(t.config.FlushIntervalMS) * time.Millisecond)
	defer ticker.Stop()

	var events []core.TransportEvent
	take := func() bool {
		events = sink.Take(t.input, events)
		for _, event := range events {
			// What a peer waits for goes alone: a batch held and tried again
			// would deliver it after its peer was told that it is lost
			if t.batchCount > 0 && event.Entry.Receipt.Urgent() != t.urgent {
				t.flush(ctx)
			}
			if t.append(event) {
				t.flush(ctx)
			}
		}
		if t.urgent && t.batchCount > 0 { // its peer waits on no fuller batch
			t.flush(ctx)
		}
		return len(events) > 0
	}
	for {
		select {
		case <-ticker.C:
			if t.batchCount > 0 {
				t.flush(ctx)
			}
		case <-t.input.Ready():
			take()
		case <-t.done:
			for take() {
			}
			if t.batchCount > 0 {
				t.flush(ctx)
			}
			return
		}
	}
}

// append serializes one event into the pending batch; true once it is full. An
// entry no source would take is left out, however often it came again.
func (t *HTTPChainSink) append(event core.TransportEvent) bool {
	receipt := event.Entry.Receipt
	if receipt.Lost() {
		receipt.Settle(1, false) // it comes again with the rest of its batch
		return false
	}
	entry, synthesized := chain.EntryFromEvent(event, t.node, t.id)
	if synthesized {
		t.synthesized.Add(1)
	}
	batch, err := t.enc.Append(t.batch, entry)
	if err != nil {
		if errors.Is(err, chain.ErrEntryTooLong) {
			t.oversized.Add(1)
		} else {
			t.logger.Error("msg", "Failed to marshal chain entry",
				"component", "http_chain_sink",
				"error", err)
		}
		receipt.Settle(1, true)
		return false
	}
	t.batch = batch
	if t.batchCount++; t.batchCount == 1 {
		t.urgent = receipt.Urgent()
	}
	if receipt != nil {
		if last := len(t.shares) - 1; last >= 0 && t.shares[last].receipt == receipt {
			t.shares[last].n++
		} else {
			t.shares = append(t.shares, share{receipt, 1})
		}
	}
	return t.batchCount >= t.config.MaxBatchCount || int64(len(t.batch)) >= t.config.MaxBatchBytes
}

// flush delivers the pending batch, retrying with backoff until shutdown ends
// it. A refusal for good drops it, whoever asks after it: no later try would be
// answered otherwise. A peer waiting for the answer is told at the first
// failure, to send the batch again itself, and waited for no longer than it waits.
func (t *HTTPChainSink) flush(ctx context.Context) {
	body := bytes.Clone(t.batch)
	count, unasked, shares, urgent := t.batchCount, t.batchCount, t.shares, t.urgent
	var until time.Time
	for _, s := range shares {
		unasked -= int64(s.n)
		if u := s.receipt.Until; urgent && (until.IsZero() || u.Before(until)) {
			until = u
		}
	}
	t.batch, t.batchCount, t.shares, t.urgent = t.batch[:0], 0, nil, false
	if urgent && time.Now().Before(t.retryAt) {
		settle(shares, false)
		return
	}

	failures, relogin := 0, false
	for {
		if failures > 0 && !relogin && !t.waitBackoff(ctx, failures) {
			break
		}
		transient, err := t.post(ctx, body, until)
		if err == nil {
			t.batchesSent.Add(1)
			t.totalProcessed.Add(uint64(count))
			t.lastProcessed.Store(time.Now())
			t.proxy.UpdateActivity(t.session.ID)
			t.refusals = 0
			settle(shares, true)
			return
		}
		t.requestErrors.Add(1)
		// The backoff is for a peer that does not answer: this one asks for a
		// login, and gets the batch with it, once
		if relogin = errors.Is(err, errToken) && !relogin && ctx.Err() == nil; relogin {
			t.logger.Info("msg", "Chain login no longer valid, logging in again",
				"component", "http_chain_sink",
				"target", t.url,
				"error", err)
			continue
		}
		switch {
		case !transient:
			t.droppedBatches.Add(1)
			t.logger.Error("msg", "Chain batch rejected, dropping",
				"component", "http_chain_sink",
				"target", t.url,
				"entries", count,
				"error", err)
			settle(shares, true) // left out: its senders would send it to the same answer
			return
		case urgent:
			t.refusals++
			t.retryAt = time.Now().Add(t.backoff(t.refusals))
			settle(shares, false)
			t.logger.Warn("msg", "Chain batch not delivered, left to its senders",
				"component", "http_chain_sink",
				"target", t.url,
				"entries", count,
				"error", err)
			return
		}
		if ctx.Err() != nil {
			break
		}
		failures++
		t.logger.Warn("msg", "Chain batch delivery failed",
			"component", "http_chain_sink",
			"target", t.url,
			"attempt", failures,
			"error", err)
	}
	settle(shares, false)
	if unasked == 0 {
		t.logger.Info("msg", "Chain batch undelivered on shutdown, its source keeps it",
			"component", "http_chain_sink",
			"target", t.url,
			"entries", count)
		return
	}
	t.droppedBatches.Add(1)
	t.logger.Warn("msg", "Chain batch dropped on shutdown",
		"component", "http_chain_sink",
		"target", t.url,
		"entries", unasked)
}

func settle(shares []share, delivered bool) {
	for _, s := range shares {
		s.receipt.Settle(s.n, delivered)
	}
}

// post sends one NDJSON batch, within the request timeout and no later than
// until when it is set; transient=true marks retryable failures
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
			err = fmt.Errorf("%w: %w", errToken, err)
		}
		return true, err
	}
	defer resp.Body.Close()
	// Drain for connection reuse, bounded so a hostile peer cannot stream forever
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrain))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case t.auth.Invalidate(resp.StatusCode, nil):
		// Token expired or the source reloaded; the retry logs in again
		return true, fmt.Errorf("%w: status %s", errToken, resp.Status)
	case resp.StatusCode == http.StatusRequestTimeout,
		resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode >= 500:
		return true, fmt.Errorf("status %s", resp.Status)
	default:
		return false, fmt.Errorf("status %s", resp.Status)
	}
}

// waitBackoff sleeps for the computed delay, interruptible by shutdown
func (t *HTTPChainSink) waitBackoff(ctx context.Context, failures int) bool {
	timer := time.NewTimer(t.backoff(failures))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// backoff is the wait after so many failures in a row
func (t *HTTPChainSink) backoff(failures int) time.Duration {
	minD := time.Duration(t.config.BackoffMinMS) * time.Millisecond
	maxD := time.Duration(t.config.BackoffMaxMS) * time.Millisecond
	return chain.BackoffDelay(minD, maxD, failures)
}
