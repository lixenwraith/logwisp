// Package netacl is the address seam of the network listeners, beside tlsx
// and authz: a Policy reads its trusted proxies' PROXY headers, refuses a peer
// by address or connection count before TLS, and an HTTP request past its rate
// or from a forwarded client the rules refuse. Its limits are auth's, as SCRAM's
// are. New returns nil when nothing is set; every method tolerates a nil receiver.
package netacl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	stdlog "log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/tlsx"

	"github.com/lixenwraith/auth/limit"
	"github.com/lixenwraith/log"
)

const (
	// warnEvery spaces a listener's WARNs reporting refusals; its counters keep all
	warnEvery = time.Minute
	v1Max     = 107  // the longest PROXY v1 line, CRLF included
	v2Max     = 2048 // the longest PROXY v2 address block, TLVs included
)

var (
	sigV1 = []byte("PROXY ")
	sigV2 = []byte("\r\n\r\n\x00\r\nQUIT\n")
	// local is where a proxy_from entry lies without a startup warning
	local = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
	}
	errScreened = errors.New("PROXY header from a peer outside proxy_from")
	// ErrDenied marks a refusal by the rules, which the Policy has reported
	ErrDenied = errors.New("refused by acl")
	// v2Families holds the family bytes v2 defines, each with the address
	// bytes taken under PROXY: TCP over IPv4 and IPv6 name the client, the
	// rest keep the socket address
	v2Families = map[byte]int{0x00: 0, 0x11: 12, 0x12: 0, 0x21: 36, 0x22: 0, 0x31: 0, 0x32: 0}
)

// Kind is what a listener serves, which decides the limits it takes and whose
// addresses its rules judge
type Kind int

const (
	TCP         Kind = iota
	HTTP             // takes requests_per_second_per_client
	HTTPProxied      // HTTP behind trusted_proxies: rules judge each forwarded client too
)

// Policy is the compiled form of config.ACLOptions for one listener
type Policy struct {
	allow, deny, proxyFrom []netip.Prefix
	headerWait             time.Duration // for a proxy's header: tlsx.HandshakeTimeout
	conns, requests        *limit.Table  // per client: maxConns at once, rps a second
	maxConns               int
	rps                    float64
	rep                    *Reporter

	denied, limited, headers atomic.Uint64
}

// New compiles the rules of a kind of listener on host, and warns of what they
// leave open. Entries are of the family core.Network gives host, as one the
// sockets never carry is a mistake; behind a proxy, allow and deny take both,
// as it names clients of either.
func New(o *config.ACLOptions, host string, kind Kind, r *Reporter) (*Policy, error) {
	if o == nil {
		return nil, nil
	}
	if err := o.Check(host, kind != TCP, kind == HTTPProxied); err != nil {
		return nil, err
	}
	proxied := o.ProxyProtocol == "required"
	rps := o.RequestsPerSecondPerClient
	if len(o.Allow)+len(o.Deny)+len(o.ProxyFrom) == 0 && o.MaxConnectionsPerClient == 0 && rps == 0 {
		return nil, nil
	}
	network, err := core.Network(host)
	if err != nil {
		return nil, err
	}
	var widened []string // entry, network pairs
	compile := func(key, network string, entries []string) ([]netip.Prefix, error) {
		var rules []netip.Prefix
		for _, e := range entries {
			prefix, err := config.ParsePrefix(e, network)
			if err != nil {
				return nil, fmt.Errorf("acl: %s entry %q: %w", key, e, err)
			}
			if m := prefix.Masked(); m != prefix {
				widened = append(widened, e, m.String())
			}
			rules = append(rules, prefix.Masked())
		}
		return rules, nil
	}
	p := &Policy{headerWait: tlsx.HandshakeTimeout, rep: r, maxConns: int(o.MaxConnectionsPerClient), rps: rps}
	if p.proxyFrom, err = compile("proxy_from", network, o.ProxyFrom); err != nil {
		return nil, err
	}
	if proxied || kind == HTTPProxied {
		network = "tcp"
	}
	if p.allow, err = compile("allow", network, o.Allow); err != nil {
		return nil, err
	}
	if p.deny, err = compile("deny", network, o.Deny); err != nil {
		return nil, err
	}
	if p.maxConns > 0 {
		p.conns = limit.New(limit.Limits{Slots: p.maxConns})
	}
	if rps > 0 {
		p.requests = limit.New(limit.Limits{Burst: max(rps, 1), Rate: rps}) // a second's worth, at least one
	}
	p.logStartup(host, widened)
	return p, nil
}

// ParseHost reads an address with or without a port, an IPv4-mapped one as IPv4
func ParseHost(s string) (netip.Addr, bool) {
	// Only a port form reaches ParseAddrPort, whose failure builds an error
	if strings.HasPrefix(s, "[") && !strings.HasSuffix(s, "]") || strings.Count(s, ":") == 1 {
		if ap, err := netip.ParseAddrPort(s); err == nil {
			return ap.Addr().Unmap(), true
		}
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	return addr.Unmap(), err == nil
}

func (p *Policy) logStartup(host string, widened []string) {
	for i := 0; i < len(widened); i += 2 {
		p.rep.Warn("acl entry has host bits set and matches its whole network", "entry", widened[i], "network", widened[i+1])
	}
	for _, q := range p.allow {
		if q.Bits() == 0 {
			p.rep.Warn("acl.allow admits every address of its family", "entry", q.String(), "hint", "list only the networks that may connect")
		}
	}
	for _, q := range p.proxyFrom {
		if Public(q) {
			p.rep.Warn("acl.proxy_from reaches public addresses, any of which may name any client", "entry", q.String(), "hint", "list only the proxies' own addresses")
		}
	}
	if len(p.allow) == 0 && len(p.deny) > 0 && everyAddress(host) {
		p.rep.Warn("Listener on every address admits all that acl.deny does not list", "hint", "set acl.allow to the networks that may connect")
	}
}

// Public reports a prefix reaching past private, loopback and link-local
// addresses, where a host anyone may run can claim to be a proxy
func Public(q netip.Prefix) bool {
	return !slices.ContainsFunc(local, func(l netip.Prefix) bool { return l.Bits() <= q.Bits() && l.Contains(q.Addr()) })
}

// WarnOpen reports a listener on every address that anyone may use: no auth
// and no acl rule. p is the listener's policy, nil without rules.
func WarnOpen(r *Reporter, host string, authed bool, p *Policy) {
	if authed || !everyAddress(host) || p != nil && len(p.allow)+len(p.deny) > 0 {
		return
	}
	r.Warn("Listener on every address admits anyone: no auth and no acl.allow",
		"host", host, "hint", "set host to 127.0.0.1, acl.allow to the networks that may connect, or auth")
}

// Reporter logs what a listener's peers cause. Of its refusals, by acl, auth
// or TLS alike, the first in a minute is a WARN with how many came since the
// last one, the rest DEBUG when kept: no peer floods lw's log, and so none
// pushes journald's rate limit over the refusals it wants hidden.
type Reporter struct {
	logger        *log.Logger
	component, id string
	epoch         time.Time     // a monotonic base: a stepped clock neither mutes nor floods the WARN
	next          atomic.Int64  // nanoseconds since epoch
	quiet         atomic.Uint64 // refusals since the last WARN
}

// NewReporter makes the Reporter of one listener
func NewReporter(l *log.Logger, component, id string) *Reporter {
	return &Reporter{logger: l, component: component, id: id, epoch: time.Now()}
}

// Warn writes a WARN naming the listener
func (r *Reporter) Warn(msg string, fields ...any) {
	r.logger.Warn(append([]any{"msg", msg, "component", r.component, "instance_id", r.id}, fields...)...)
}

// Refused logs a refusal. fields, the detail after msg, runs only for a
// record that is written, so a muted refusal costs no allocation.
func (r *Reporter) Refused(msg string, fields func() []any) {
	now, next := int64(time.Since(r.epoch)), r.next.Load()
	if now >= next && r.next.CompareAndSwap(next, now+int64(warnEvery)) {
		r.Warn(msg+"; more within a minute are DEBUG", append(fields(), "refused_since_last_warn", r.quiet.Swap(0))...)
		return
	}
	r.quiet.Add(1)
	if r.logger.Enabled(log.LevelDebug) {
		r.logger.Debug(append([]any{"msg", msg, "component", r.component, "instance_id", r.id}, fields()...)...)
	}
}

// ErrorLog is the listener's http.Server ErrorLog, through lw's log and its
// escaping. What the server reports a peer causes at will, a failed TLS
// handshake or an HTTP/2 protocol error a connection, so each is a refusal;
// a handler's panic and a failed accept, lw's own faults, are always a WARN.
func (r *Reporter) ErrorLog() *stdlog.Logger {
	return stdlog.New(errorLog{r}, "", 0)
}

type errorLog struct{ r *Reporter }

func (w errorLog) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	switch rest, handshake := strings.CutPrefix(msg, "http: TLS handshake error from "); {
	case handshake:
		addr, reason, _ := strings.Cut(rest, ": ")
		w.r.Refused("TLS handshake failed", func() []any { return []any{"remote_addr", addr, "error", reason} })
	case strings.Contains(msg, "panic serving"), strings.HasPrefix(msg, "http: Accept error"):
		w.r.Warn(msg)
	default:
		w.r.Refused("HTTP connection error", func() []any { return []any{"error", msg} })
	}
	return len(p), nil
}

func everyAddress(host string) bool {
	addr, err := netip.ParseAddr(host)
	return host == "" || err == nil && addr.IsUnspecified()
}

// in reports whether addr lies in a rule, matched unmapped and without its
// zone: a zoned address is in no prefix
func in(rules []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(rules, func(q netip.Prefix) bool { return q.Contains(addr) })
}

// admits applies the rules: deny wins, then a set allow list admits only its
// entries. A peer whose address is unknown is refused.
func (p *Policy) admits(addr netip.Addr) bool {
	return addr.IsValid() && !in(p.deny, addr) && (len(p.allow) == 0 || in(p.allow, addr))
}

// proxies reports a peer in proxy_from. A zoned one never is: a link-local
// address is any link's to claim.
func (p *Policy) proxies(addr netip.Addr) bool {
	addr = addr.Unmap()
	return slices.ContainsFunc(p.proxyFrom, func(q netip.Prefix) bool { return q.Contains(addr) })
}

func addrOf(c net.Conn) netip.Addr {
	if t, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return t.AddrPort().Addr()
	}
	return netip.Addr{}
}

// Listener returns ln deciding each peer before Accept returns it. Headers are
// read off the accept loop, so a slow proxy holds only its own connection; the
// loop starts at once, so call this in Start. A nil Policy returns ln.
func (p *Policy) Listener(ln net.Listener) net.Listener {
	if p == nil {
		return ln
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{Listener: ln, p: p, accepted: make(chan accepted), ctx: ctx, cancel: cancel}
	go l.run()
	return l
}

type listener struct {
	net.Listener
	p        *Policy
	accepted chan accepted
	ctx      context.Context // done at Close
	cancel   context.CancelFunc
}

type accepted struct {
	conn net.Conn
	err  error
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case a := <-l.accepted:
		return a.conn, a.err
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

// Close also closes the connections still sending a header
func (l *listener) Close() error {
	l.cancel()
	return l.Listener.Close()
}

func (l *listener) run() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			if !l.deliver(nil, err) || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		switch {
		case l.p.proxies(addrOf(c)):
			go l.proxied(c)
		case len(l.p.proxyFrom) > 0:
			l.admit(&conn{Conn: c, r: bufio.NewReaderSize(c, v1Max), screen: l.p})
		default:
			l.admit(c)
		}
	}
}

// proxied reads the header of a peer in proxy_from, then admits the
// connection by the client it names
func (l *listener) proxied(c net.Conn) {
	stop := context.AfterFunc(l.ctx, func() { c.Close() })
	c.SetReadDeadline(time.Now().Add(l.p.headerWait))
	br := bufio.NewReaderSize(c, v1Max)
	client, found, err := readHeader(br)
	c.SetReadDeadline(time.Time{})
	if !stop() {
		return // closed with the listener
	}
	pc := &conn{Conn: c, r: br}
	switch {
	case err != nil:
		l.p.refuse(c, &l.p.denied, "PROXY header: "+err.Error())
		return
	case !found:
		l.p.refuse(c, &l.p.denied, "no PROXY header")
		return
	case found:
		l.p.headers.Add(1)
		if client.IsValid() {
			pc.client = net.TCPAddrFromAddrPort(client)
		}
	}
	l.admit(pc)
}

// admit hands c to Accept if the rules admit the address it ends with, and
// that client has a connection to spare, which closing c returns
func (l *listener) admit(c net.Conn) {
	addr := addrOf(c)
	if !l.p.admits(addr) {
		l.p.refuse(c, &l.p.denied, "address rules")
		return
	}
	if l.p.conns != nil {
		key := limit.Addr(addr)
		if !l.p.conns.Take(key) {
			l.p.refuse(c, &l.p.limited, "max_connections_per_client")
			return
		}
		pc, ok := c.(*conn)
		if !ok {
			pc = &conn{Conn: c}
		}
		pc.release = func() { l.p.conns.Release(key) }
		c = pc
	}
	l.deliver(c, nil)
}

func (l *listener) deliver(c net.Conn, err error) bool {
	select {
	case l.accepted <- accepted{c, err}:
		return true
	case <-l.ctx.Done():
		if c != nil {
			c.Close()
		}
		return false
	}
}

// refuse closes c and counts it, first: a peer that sees the close sees the
// count
func (p *Policy) refuse(c net.Conn, count *atomic.Uint64, reason string) {
	count.Add(1)
	c.Close()
	p.rep.Refused("Connection refused by acl", func() []any { return p.fields(fmt.Sprint(c.RemoteAddr()), PeerAddr(c), reason) })
}

func (p *Policy) fields(client, peer, reason string) []any {
	fields := []any{"remote_addr", client, "reason", reason, "acl_denied", p.denied.Load(), "acl_limited", p.limited.Load()}
	if peer != "" {
		fields = append(fields, "peer_addr", peer)
	}
	return fields
}

// Requests answers 429 to a client past requests_per_second_per_client.
// client names it in a request (nil: the socket peer); a nil Policy, or one
// without the limit, returns next.
func (p *Policy) Requests(next http.Handler, client func(*http.Request) string) http.Handler {
	if p == nil || p.requests == nil {
		return next
	}
	if client == nil {
		client = func(r *http.Request) string { return r.RemoteAddr }
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, _ := ParseHost(client(r))
		if key := limit.Addr(addr); !p.requests.Take(key) {
			p.limited.Add(1)
			p.rep.Refused("Request refused by acl", func() []any {
				return p.fields(client(r), ContextPeerAddr(r.Context()), "requests_per_second_per_client")
			})
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(p.requests.Wait(key).Seconds())))))
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Forwarded applies the rules to a client an L7 proxy, peer, forwarded, the
// proxy having passed them at connect; a refusal counts in acl_denied
func (p *Policy) Forwarded(client netip.Addr, peer string) error {
	if p == nil || p.admits(client) {
		return nil
	}
	p.denied.Add(1)
	p.rep.Refused("Request refused by acl", func() []any { return p.fields(client.String(), peer, "address rules") })
	return fmt.Errorf("forwarded client %s %w", client, ErrDenied)
}

// conn is read through the buffer its first bytes went to: past a PROXY
// header, whose client it reports, or under a screen refusing one from a peer
// outside proxy_from at the first Read. Closing it releases its client's slot.
type conn struct {
	net.Conn
	r       *bufio.Reader // nil: read the socket
	client  net.Addr      // nil keeps the socket's
	screen  *Policy
	release func() // nil without max_connections_per_client
	once    sync.Once
	closed  sync.Once
	err     error
}

func (c *conn) Read(b []byte) (int, error) {
	c.once.Do(func() {
		if c.screen == nil {
			return
		}
		if v, _ := signature(c.r); v != 0 {
			c.err = errScreened
			c.screen.refuse(c, &c.screen.denied, errScreened.Error())
		}
	})
	switch {
	case c.err != nil:
		return 0, c.err
	case c.r == nil:
		return c.Conn.Read(b)
	}
	return c.r.Read(b)
}

func (c *conn) Close() error {
	if c.release != nil {
		c.closed.Do(c.release)
	}
	return c.Conn.Close()
}

// CloseWrite keeps the half-close net/http sends before dropping a connection
// with a body unread, lest the peer get a reset instead of the answer
func (c *conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *conn) RemoteAddr() net.Addr {
	if c.client != nil {
		return c.client
	}
	return c.Conn.RemoteAddr()
}

// PeerAddr is the proxy whose PROXY header named c's client, "" when c came
// direct; c may be the *tls.Conn over the listener's connection
func PeerAddr(c net.Conn) string {
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = t.NetConn()
	}
	if pc, ok := c.(*conn); ok && pc.client != nil {
		return pc.Conn.RemoteAddr().String()
	}
	return ""
}

type peerKey struct{}

// ConnContext, as an http.Server's, carries PeerAddr to the requests of a
// connection for ContextPeerAddr
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if peer := PeerAddr(c); peer != "" {
		return context.WithValue(ctx, peerKey{}, peer)
	}
	return ctx
}

func ContextPeerAddr(ctx context.Context) string {
	peer, _ := ctx.Value(peerKey{}).(string)
	return peer
}

// signature reads as far as tells whether a PROXY header starts the stream:
// its version, or 0 when other bytes or none come first
func signature(br *bufio.Reader) (int, error) {
	for n := 1; ; n++ {
		b, err := br.Peek(n)
		switch {
		case len(b) == 0 || !bytes.HasPrefix(sigV1, b) && !bytes.HasPrefix(sigV2, b):
			return 0, nil
		case bytes.Equal(b, sigV1):
			return 1, nil
		case bytes.Equal(b, sigV2):
			return 2, nil
		case err != nil:
			return 0, fmt.Errorf("signature cut short: %w", err)
		}
	}
}

// readHeader reads the PROXY header starting br, if one does: found is false,
// with nothing consumed, when none does. The client is invalid for LOCAL,
// UNKNOWN and the families v2 leaves to the socket address.
func readHeader(br *bufio.Reader) (client netip.AddrPort, found bool, err error) {
	v, err := signature(br)
	switch v {
	case 1:
		client, err = readV1(br)
	case 2:
		client, err = readV2(br)
	}
	return client, v != 0 && err == nil, err
}

// readV1 reads "PROXY TCP4|TCP6 src dst sport dport\r\n" or "PROXY UNKNOWN...\r\n"
func readV1(br *bufio.Reader) (netip.AddrPort, error) {
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return netip.AddrPort{}, fmt.Errorf("v1 line over %d bytes", v1Max)
	} else if err != nil {
		return netip.AddrPort{}, fmt.Errorf("v1 line cut short: %w", err)
	}
	s, crlf := strings.CutSuffix(string(line), "\r\n")
	f := strings.Split(s, " ")
	switch {
	case !crlf:
		return netip.AddrPort{}, errors.New("v1 line not ended by CRLF")
	case f[1] == "UNKNOWN":
		return netip.AddrPort{}, nil
	case len(f) != 6 || f[1] != "TCP4" && f[1] != "TCP6":
		return netip.AddrPort{}, fmt.Errorf("malformed v1 line %q", s)
	}
	src, err1 := netip.ParseAddr(f[2])
	dst, err2 := netip.ParseAddr(f[3])
	port, err3 := strconv.ParseUint(f[4], 10, 16)
	_, err4 := strconv.ParseUint(f[5], 10, 16)
	four := f[1] == "TCP4"
	if errors.Join(err1, err2, err3, err4) != nil || src.Zone()+dst.Zone() != "" || src.Is4() != four || dst.Is4() != four {
		return netip.AddrPort{}, fmt.Errorf("malformed v1 line %q", s)
	}
	return netip.AddrPortFrom(src.Unmap(), uint16(port)), nil
}

// readV2 reads the 16-byte prefix and the block after it, taking the address
// of TCP over IPv4 or IPv6 and skipping the rest, TLVs included
func readV2(br *bufio.Reader) (netip.AddrPort, error) {
	h, err := br.Peek(16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("v2 prefix cut short: %w", err)
	}
	cmd, fam, n := h[12], h[13], int(binary.BigEndian.Uint16(h[14:]))
	need, known := v2Families[fam]
	if cmd&0xf != 1 {
		need, known = 0, true // LOCAL ignores the block
	}
	switch {
	case cmd>>4 != 2 || cmd&0xf > 1:
		return netip.AddrPort{}, fmt.Errorf("v2 version and command %#x", cmd)
	case !known:
		return netip.AddrPort{}, fmt.Errorf("v2 family %#x", fam)
	case n > v2Max:
		return netip.AddrPort{}, fmt.Errorf("v2 block of %d bytes over %d", n, v2Max)
	case n < need:
		return netip.AddrPort{}, fmt.Errorf("v2 block of %d bytes short for family %#x", n, fam)
	}
	br.Discard(16)
	var client netip.AddrPort
	if need > 0 {
		b, err := br.Peek(need)
		if err != nil {
			return netip.AddrPort{}, fmt.Errorf("v2 block cut short: %w", err)
		}
		addr, _ := netip.AddrFromSlice(b[:(need-4)/2]) // source, destination, two ports
		client = netip.AddrPortFrom(addr.Unmap(), binary.BigEndian.Uint16(b[need-4:]))
	}
	if _, err := br.Discard(n); err != nil {
		return netip.AddrPort{}, fmt.Errorf("v2 block cut short: %w", err)
	}
	return client, nil
}

// Describe renders the policy for log lines, stats and the status endpoint
func (p *Policy) Describe() string {
	if p == nil {
		return "none"
	}
	allow := "any"
	if len(p.allow) > 0 {
		allow = fmt.Sprint(len(p.allow))
	}
	s := fmt.Sprintf("allow=%s deny=%d", allow, len(p.deny))
	if len(p.proxyFrom) > 0 {
		s += fmt.Sprintf(" proxy_protocol=required proxy_from=%d", len(p.proxyFrom))
	}
	if p.conns != nil {
		s += fmt.Sprintf(" max_connections_per_client=%d", p.maxConns)
	}
	if p.requests != nil {
		s += fmt.Sprintf(" requests_per_second_per_client=%g", p.rps)
	}
	return s
}

// Refused counts the refusals by the rules and by the per-client limits
func (p *Policy) Refused() (denied, limited uint64) {
	if p == nil {
		return 0, 0
	}
	return p.denied.Load(), p.limited.Load()
}

// Stats reports the policy for a plugin's stats details, merged in with
// maps.Copy beside authz's. A nil Policy reports nothing.
func (p *Policy) Stats() map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{"acl": p.Describe(), "acl_denied": p.denied.Load(), "acl_limited": p.limited.Load(),
		"acl_proxy_headers": p.headers.Load()}
}
