package netacl

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"

	"github.com/lixenwraith/log"
)

func mustNew(t *testing.T, host string, o config.ACLOptions) *Policy {
	t.Helper()
	p, err := New(&o, host, HTTP, NewReporter(log.NewLogger(), "test", "acl"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Of a listener's refusals the first in a minute is a WARN with the number
// since the last WARN, the rest DEBUG: no peer floods lw's log. What its HTTP
// server reports of a peer is a refusal too; a handler's panic and a failed
// accept are always a WARN.
func TestRefusalsWarnOnceAMinuteTheRestAtDebug(t *testing.T) {
	var out bytes.Buffer
	logger := log.NewLogger()
	logger.SetConsoleWriter(&out)
	if err := logger.ApplyConfigString("level=debug", "format=txt"); err != nil || logger.Start() != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Shutdown() })
	r := NewReporter(logger, "test", "acl")
	refuse := func() { r.Refused("Connection refused by acl", func() []any { return []any{"reason", "test"} }) }
	refuse()
	refuse()
	refuse()
	r.next.Store(0) // a minute later
	refuse()
	server := r.ErrorLog()
	server.Print("http: TLS handshake error from 192.0.2.1:1: EOF")
	server.Print("http2: server connection error from 192.0.2.1:2: PROTOCOL_ERROR")
	server.Print("http: panic serving 192.0.2.1:3: boom")
	server.Print("http: Accept error: accept tcp4 127.0.0.1:1: too many open files; retrying in 5ms")
	if err := logger.Flush(time.Second); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Count(got, " WARN msg") != 4 || strings.Count(got, " DEBUG msg") != 4 ||
		!strings.Contains(got, "refused_since_last_warn 0") || !strings.Contains(got, "refused_since_last_warn 2") ||
		!strings.Contains(got, `WARN msg "http: panic serving`) || !strings.Contains(got, `WARN msg "http: Accept error`) {
		t.Fatalf("logged:\n%s", got)
	}
}

// Deny wins over allow, a set allow list admits only its entries, an empty
// one admits all not denied, an IPv4-mapped peer matches as IPv4, and a peer
// of unknown address is refused.
func TestDenyWinsThenAllowListAdmitsOnlyItsEntries(t *testing.T) {
	listed := mustNew(t, "0.0.0.0", config.ACLOptions{Allow: []string{"127.0.0.0/8"}, Deny: []string{"127.0.0.2"}})
	denyOnly := mustNew(t, "0.0.0.0", config.ACLOptions{Deny: []string{"10.0.0.0/8"}})
	for _, c := range []struct {
		p    *Policy
		addr string
		want bool
	}{
		{listed, "127.0.0.1", true},
		{listed, "127.0.0.2", false},
		{listed, "192.0.2.1", false},
		{denyOnly, "10.1.2.3", false},
		{denyOnly, "192.0.2.1", true},
		{denyOnly, "::ffff:10.1.2.3", false},
		{denyOnly, "", false},
	} {
		addr, _ := netip.ParseAddr(c.addr)
		if got := c.p.admits(addr); got != c.want {
			t.Errorf("%s under %s: admitted %v", c.addr, c.p.Describe(), got)
		}
	}
}

// Entries are of the family core.Network gives the listener's host, as its
// sockets carry no other: IPv4 on an IPv4 listener, IPv6 on an IPv6 one,
// either behind a hostname; never IPv4-mapped, never with a zone. Behind
// proxy_from, which keeps that family, or trusted_proxies, deny takes both: the
// proxy names either.
func TestEntriesFollowTheListenerFamily(t *testing.T) {
	for _, c := range []struct {
		host, from, entry string
		ok                bool
	}{
		{"0.0.0.0", "", "10.0.0.0/8", true},
		{"0.0.0.0", "", "2001:db8::/32", false},
		{"::", "", "2001:db8::1", true},
		{"::", "", "10.0.0.1", false},
		{"::", "", "::ffff:10.0.0.1", false},
		{"::", "", "fe80::1%eth0", false},
		{"logs.example", "", "10.0.0.0/8", true},
		{"logs.example", "", "2001:db8::/32", true},
		{"0.0.0.0", "10.0.0.5", "2001:db8::/32", true},
		{"0.0.0.0", "2001:db8::5", "10.0.0.0/8", false},
	} {
		o := &config.ACLOptions{Deny: []string{c.entry}}
		if c.from != "" {
			o.ProxyProtocol, o.ProxyFrom = "required", []string{c.from}
		}
		if _, err := New(o, c.host, HTTP, NewReporter(log.NewLogger(), "test", "acl")); (err == nil) != c.ok {
			t.Errorf("%s behind %q on %q: %v", c.entry, c.from, c.host, err)
		}
	}
	if _, err := New(&config.ACLOptions{Deny: []string{"2001:db8::/32"}}, "127.0.0.1", HTTPProxied, NewReporter(log.NewLogger(), "test", "acl")); err != nil {
		t.Errorf("IPv6 entry behind trusted_proxies: %v", err)
	}
}

// A link-local peer carries its interface zone, which no prefix contains: the
// rules match it without, or a deny of fe80::/10 would admit it. It is never
// a proxy, as any link can claim its address.
func TestZonedPeerMatchesRulesButIsNoProxy(t *testing.T) {
	p := mustNew(t, "::", config.ACLOptions{Deny: []string{"fe80::/10"}, ProxyProtocol: "required", ProxyFrom: []string{"fe80::/10"}})
	if zoned := netip.MustParseAddr("fe80::1%eth0"); p.admits(zoned) || p.proxies(zoned) {
		t.Fatal("a zoned link-local peer passed the deny of its prefix, or as a proxy")
	}
}

// A refused peer is closed as it is accepted and counted: the plugin's
// Accept returns the next admitted one.
func TestRefusedPeerNeverReachesAccept(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{Deny: []string{"192.0.2.0/24"}})
	ln, dial := listening(t, p)
	refused := dial("192.0.2.1")
	dial("127.0.0.1")
	if got := accept(t, ln).RemoteAddr().String(); !strings.HasPrefix(got, "127.0.0.1:") {
		t.Fatalf("Accept returned %s", got)
	}
	closed(t, refused)
	if n := p.Stats()["acl_denied"]; n != uint64(1) {
		t.Fatalf("acl_denied = %v", n)
	}
}

// proxy_protocol and proxy_from come together: either alone is a mistake, as
// is a mode that is neither off nor required
func TestProxyProtocolAndProxyFromComeTogether(t *testing.T) {
	for _, c := range []struct {
		mode string
		from []string
		ok   bool
	}{
		{"required", nil, false},
		{"", []string{"127.0.0.1"}, false},
		{"off", []string{"127.0.0.1"}, false},
		{"always", nil, false},
		{"optional", []string{"127.0.0.1"}, false},
		{"required", []string{"127.0.0.1"}, true},
	} {
		_, err := New(&config.ACLOptions{ProxyProtocol: c.mode, ProxyFrom: c.from}, "127.0.0.1", HTTP, NewReporter(log.NewLogger(), "test", "acl"))
		if (err == nil) != c.ok {
			t.Errorf("proxy_protocol %q with proxy_from %v: %v", c.mode, c.from, err)
		}
	}
}

// A v1 or v2 header names the client, IPv4-mapped as IPv4 (as throttling
// keys it), and leaves the bytes after it, TLVs skipped.
func TestHeaderNamesItsClient(t *testing.T) {
	for _, c := range []struct{ header, client string }{
		{"PROXY TCP4 198.51.100.1 192.0.2.1 40000 443\r\n", "198.51.100.1:40000"},
		{"PROXY TCP6 2001:db8::1 2001:db8::2 40000 443\r\n", "[2001:db8::1]:40000"},
		{"PROXY TCP6 ::ffff:198.51.100.1 ::ffff:192.0.2.1 40000 443\r\n", "198.51.100.1:40000"},
		{v2(0x21, 0x11, block("198.51.100.1", "192.0.2.1")), "198.51.100.1:40000"},
		{v2(0x21, 0x21, block("2001:db8::1", "2001:db8::2", 0x04, 0x00, 0x01, 0xff)), "[2001:db8::1]:40000"},
		{v2(0x21, 0x21, block("::ffff:198.51.100.1", "::ffff:192.0.2.1")), "198.51.100.1:40000"},
	} {
		client, found, rest, err := parseHeader(c.header + "rest")
		if err != nil || !found || client.String() != c.client || rest != "rest" {
			t.Errorf("%q: client %v found %v rest %q: %v", c.header, client, found, rest, err)
		}
	}
}

// LOCAL, UNKNOWN and the families v2 leaves unspecified keep the socket
// address, whatever address block they carry
func TestLocalAndUnknownKeepTheSocketAddress(t *testing.T) {
	for _, header := range []string{
		"PROXY UNKNOWN\r\n",
		"PROXY UNKNOWN " + strings.Repeat("x", 91) + "\r\n", // 107 bytes
		v2(0x20, 0x11, block("198.51.100.1", "192.0.2.1")),
		v2(0x20, 0x00, nil),
		v2(0x21, 0x00, nil),
		v2(0x21, 0x12, block("198.51.100.1", "192.0.2.1")),
		v2(0x21, 0x31, make([]byte, 216)),
	} {
		client, found, rest, err := parseHeader(header + "rest")
		if err != nil || !found || client.IsValid() || rest != "rest" {
			t.Errorf("%q: client %v found %v rest %q: %v", header, client, found, rest, err)
		}
	}
}

// A malformed, oversized or truncated header is an error, never a client
func TestMalformedHeaderIsRefused(t *testing.T) {
	inet := v2(0x21, 0x11, block("198.51.100.1", "192.0.2.1"))
	for _, header := range []string{
		"PROXY UNKNOWN 198.51.100.1 192.0.2.1 40000 443\n",
		"PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n",
		"PROXY TCP4 2001:db8::1 192.0.2.1 40000 443\r\n",
		"PROXY TCP4 198.51.100.1 2001:db8::2 40000 443\r\n",
		"PROXY TCP6 198.51.100.1 192.0.2.1 40000 443\r\n",
		"PROXY TCP4 198.51.100.1 192.0.2.1 70000 443\r\n",
		"PROXY TCP4 198.51.100.1 192.0.2.1 40000\r\n",
		"PROXY TCP6 fe80::1%eth0 fe80::2 40000 443\r\n",
		"PROXY UDP4 198.51.100.1 192.0.2.1 40000 443\r\n",
		"PROXY TCP4 198.51.100.1 192.0.2.1 40000 443",
		"PROX",
		v2(0x11, 0x11, block("198.51.100.1", "192.0.2.1")),
		v2(0x22, 0x11, block("198.51.100.1", "192.0.2.1")),
		v2(0x21, 0x41, block("198.51.100.1", "192.0.2.1")),
		v2(0x21, 0x11, make([]byte, v2Max+1)),
		v2(0x21, 0x11, block("198.51.100.1", "192.0.2.1")[:8]) + "rest",
		inet[:14],
		inet[:20],
	} {
		if client, found, _, err := parseHeader(header); err == nil || found {
			t.Errorf("%q: client %v found %v, no error", header, client, found)
		}
	}
}

// A peer outside proxy_from that sends a header is refused at its first
// read, as the header is spoofable; its other bytes pass untouched
func TestHeaderFromUnlistedPeerIsRefused(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{ProxyProtocol: "required", ProxyFrom: []string{"10.0.0.1"}})
	ln, dial := listening(t, p)
	for _, c := range []struct {
		send    string
		refused bool
	}{
		{"PROXY TCP4 198.51.100.1 192.0.2.1 40000 443\r\n", true},
		{v2(0x21, 0x11, block("198.51.100.1", "192.0.2.1")), true},
		{"POST / HTTP/1.1\r\n", false},
	} {
		go dial("192.0.2.9").Write([]byte(c.send))
		b := make([]byte, len(c.send))
		_, err := io.ReadFull(accept(t, ln), b)
		if (err != nil) != c.refused || !c.refused && string(b) != c.send {
			t.Errorf("%q from an unlisted peer: read %q, %v", c.send, b, err)
		}
	}
	if n := p.denied.Load(); n != 2 {
		t.Fatalf("acl_denied = %d", n)
	}
}

// A peer in proxy_from must send a header: a client it forwarded without one
// would pass as the proxy
func TestListedPeerWithoutHeaderIsRefused(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{ProxyProtocol: "required", ProxyFrom: []string{"127.0.0.1"}})
	_, dial := listening(t, p)
	peer := dial("127.0.0.1")
	peer.Write([]byte("GET /"))
	closed(t, peer)
}

// The client a header names is what the rules, RemoteAddr and the stats see;
// the proxy stays as PeerAddr, under TLS too
func TestRulesSeeTheClientAHeaderNames(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{ProxyProtocol: "required", ProxyFrom: []string{"127.0.0.1"}, Deny: []string{"198.51.100.2"}})
	ln, dial := listening(t, p)
	denied := dial("127.0.0.1")
	denied.Write([]byte("PROXY TCP4 198.51.100.2 192.0.2.1 40000 443\r\n"))
	go dial("127.0.0.1").Write([]byte("PROXY TCP4 198.51.100.1 192.0.2.1 40000 443\r\nhello"))
	conn := accept(t, ln)
	b := make([]byte, 5)
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello" {
		t.Fatalf("read %q: %v", b, err)
	}
	if got, peer := conn.RemoteAddr().String(), PeerAddr(tls.Server(conn, nil)); got != "198.51.100.1:40000" || peer != "127.0.0.1:40000" {
		t.Fatalf("RemoteAddr %s, PeerAddr %q", got, peer)
	}
	closed(t, denied)
	if s := p.Stats(); s["acl_proxy_headers"] != uint64(2) || s["acl_denied"] != uint64(1) {
		t.Fatalf("stats %v", s)
	}
}

// A header still on its way holds only its own connection, and is refused
// at the deadline
func TestSlowHeaderHoldsOnlyItsConnection(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{ProxyProtocol: "required", ProxyFrom: []string{"127.0.0.1"}})
	p.headerWait = time.Second
	ln, dial := listening(t, p)
	slow := dial("127.0.0.1")
	slow.Write([]byte("PROXY TCP4 198"))
	dial("192.0.2.9")
	if got := accept(t, ln).RemoteAddr().String(); !strings.HasPrefix(got, "192.0.2.9:") || p.denied.Load() != 0 {
		t.Fatalf("Accept returned %s after %d refusals", got, p.denied.Load())
	}
	closed(t, slow)
	if n := p.denied.Load(); n != 1 {
		t.Fatalf("acl_denied = %d", n)
	}
}

// Close also closes the connections whose header has not arrived
func TestCloseReleasesHeadersInFlight(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{ProxyProtocol: "required", ProxyFrom: []string{"127.0.0.1"}})
	ln, dial := listening(t, p)
	slow := dial("127.0.0.1")
	slow.Write([]byte("PROXY "))
	ln.Close()
	closed(t, slow)
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
}

// A client holds at most max_connections_per_client at once, counted by the
// address it ends with: behind proxy_from, the one its header names. Closing
// a connection returns its slot; refusals count in acl_limited.
func TestConnectionsPerClientAreCapped(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{MaxConnectionsPerClient: 2, ProxyProtocol: "required", ProxyFrom: []string{"127.0.0.1"}})
	ln, dial := listening(t, p)
	dial("192.0.2.1")
	first := accept(t, ln)
	dial("192.0.2.1")
	accept(t, ln)
	third := dial("127.0.0.1")
	third.Write([]byte("PROXY TCP4 192.0.2.1 192.0.2.9 40000 443\r\n"))
	closed(t, third)
	go dial("127.0.0.1").Write([]byte("PROXY TCP4 192.0.2.2 192.0.2.9 40000 443\r\n"))
	accept(t, ln)
	first.Close()
	dial("192.0.2.1")
	accept(t, ln)
	if denied, limited := p.Refused(); denied != 0 || limited != 1 {
		t.Fatalf("acl_denied %d, acl_limited %d", denied, limited)
	}
}

// A capped connection still half-closes, as net/http does before dropping one
// with a body unread
func TestCappedConnectionHalfCloses(t *testing.T) {
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := mustNew(t, "127.0.0.1", config.ACLOptions{MaxConnectionsPerClient: 1}).Listener(inner)
	t.Cleanup(func() { ln.Close() })
	peer, err := net.Dial("tcp4", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if cw, ok := accept(t, ln).(interface{ CloseWrite() error }); !ok || cw.CloseWrite() != nil {
		t.Fatal("the accepted connection cannot half-close")
	}
	closed(t, peer)
}

// requests_per_second_per_client answers 429 to a client past its budget, a
// second's worth and at least one request, counted by the address client
// names, with the seconds until its next; refusals count in acl_limited
func TestRequestsPerClientAreRateLimited(t *testing.T) {
	p := mustNew(t, "127.0.0.1", config.ACLOptions{RequestsPerSecondPerClient: 0.5})
	h := p.Requests(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		func(r *http.Request) string { return r.Header.Get("X-Client") })
	get := func(client string) *httptest.ResponseRecorder {
		w, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("X-Client", client)
		h.ServeHTTP(w, r)
		return w
	}
	for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		if got := get("192.0.2.1"); got.Code != want {
			t.Fatalf("request %d: %d, want %d", i, got.Code, want)
		}
	}
	if got := get("192.0.2.1").Header().Get("Retry-After"); got != "2" {
		t.Fatalf("Retry-After %q, want 2", got)
	}
	if got := get("192.0.2.2:5000"); got.Code != http.StatusOK {
		t.Fatalf("another client: %d", got.Code)
	}
	if _, limited := p.Refused(); limited != 2 {
		t.Fatalf("acl_limited %d", limited)
	}
}

// Limits count an IPv6 client by its /64, which one host holds whole, and a
// link-local one per link; an IPv4-mapped client counts as IPv4, a NAT64 one
// as the IPv4 client it carries. A zone no interface here could have, which
// only a forwarded hop carries, is no link.
func TestKeyGroupsOneHostsAddresses(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"2001:db8::1", "2001:db8::2", true},
		{"2001:db8::1", "2001:db8:0:1::1", false},
		{"fe80::1%eth0", "fe80::2%eth0", true},
		{"fe80::1%eth0", "fe80::1%eth1", false},
		{"2001:db8::1%a", "2001:db8::1%b", true},
		{"fe80::1%" + strings.Repeat("a", 16), "fe80::1%" + strings.Repeat("b", 16), true},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
		{"64:ff9b::192.0.2.1", "192.0.2.1", true},
		{"64:ff9b::192.0.2.1", "64:ff9b::192.0.2.2", false},
	} {
		a, b := Key(netip.MustParseAddr(c.a)), Key(netip.MustParseAddr(c.b))
		if (a == b) != c.same {
			t.Errorf("%s keys %q, %s keys %q", c.a, a, c.b, b)
		}
	}
}

// A /48, 65,536 /64s that tunnel brokers hand out free, holds at most a
// sixteenth of a table's clients, and of the pool its slots stand for; a
// client of another /48, or of IPv4, still gets in
func TestA48HoldsASixteenthOfATable(t *testing.T) {
	in48 := func(net, host int) Client {
		return Key(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 4: byte(net), 6: byte(host >> 8), 7: byte(host), 15: 1}))
	}
	keys := NewTable(1, 1, 0, 0)
	for i := range maxClients / netShare {
		if !keys.Take(in48(0, i)) {
			t.Fatalf("/64 %d of a /48 refused", i)
		}
	}
	if keys.Take(in48(0, maxClients/netShare)) || !keys.Take(in48(1, 0)) || !keys.Take(Key(netip.MustParseAddr("192.0.2.1"))) {
		t.Fatal("a /48 took more than its share of clients, or another was refused")
	}
	logins := NewTable(10, 1, 4, 4096)
	for i := range 4096 / netShare {
		if !logins.Take(in48(0, i/4)) {
			t.Fatalf("slot %d of a /48 refused", i)
		}
	}
	if logins.Take(in48(0, 4096)) || !logins.Take(in48(1, 0)) {
		t.Fatal("a /48 took more than its share of slots, or another was refused")
	}
	logins.Release(in48(0, 0))
	if !logins.Take(in48(0, 4096)) {
		t.Fatal("a released slot still counts against its /48")
	}
}

// Refunded attempts cost nothing and released ones keep their cost; slots are
// capped once taken, so concurrent attempts cannot all pass; a full table
// refuses new clients; the sweep frees clients whose holds expired or whose
// bucket is full again, however slow its refill, and keeps the rest's budgets
// as it shrinks the map.
func TestTableBounds(t *testing.T) {
	ip := func(s string) Client { return Key(netip.MustParseAddr(s)) }
	tb := NewTable(10, 1, 4, 0)
	for i := range 20 {
		if !tb.Take(ip("10.0.0.1")) {
			t.Fatalf("refunded attempt %d refused", i)
		}
		tb.Hold(ip("10.0.0.1"), strconv.Itoa(i), time.Now().Add(time.Minute))
		tb.Done(ip("10.0.0.1"), strconv.Itoa(i))
		tb.Refund(ip("10.0.0.1"))
	}
	for i := range 4 {
		if !tb.Take(ip("10.0.0.2")) {
			t.Fatalf("slot %d refused", i)
		}
	}
	if tb.Take(ip("10.0.0.2")) {
		t.Fatal("an attempt beyond the slots was admitted before any hold")
	}
	tb.Release(ip("10.0.0.2"))
	if !tb.Take(ip("10.0.0.2")) {
		t.Fatal("a released slot still counts")
	}
	for range 10 {
		tb.Take(ip("10.0.0.3"))
		tb.Release(ip("10.0.0.3"))
	}
	if tb.Take(ip("10.0.0.3")) {
		t.Fatal("releasing its slots refilled a client's bucket")
	}
	for i := len(tb.clients); i < maxClients; i++ {
		tb.clients[netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}).String()] = &client{
			seen: time.Now(), held: map[string]time.Time{"abandoned": time.Now().Add(time.Second)},
		}
	}
	tb.peak = maxClients // as Take counts the clients it adds
	if tb.Take(ip("192.0.2.1")) {
		t.Fatal("a full table admitted a new client")
	}
	tb.sweep(time.Now().Add(2 * tb.idle))
	if len(tb.clients) != 1 || tb.Take(ip("10.0.0.2")) {
		t.Fatalf("%d clients left after their holds expired, want 10.0.0.2 still holding its slots", len(tb.clients))
	}
	rate := NewTable(1, 1, 0, 0)
	rate.Take(ip("10.0.0.4"))
	if rate.sweep(time.Now().Add(1100 * time.Millisecond)); len(rate.clients) != 0 {
		t.Fatal("a client outlived the refill of its bucket")
	}
	slow := NewTable(1, 1e-11, 0, 0) // a refill past a Duration's range
	if !slow.Take(ip("10.0.0.5")) || slow.Take(ip("10.0.0.5")) {
		t.Fatal("a client whose refill outlasts a Duration was admitted again at once")
	}
}

// Whatever the bytes, the parser neither panics nor reads past a header's
// bound, consumes nothing when no header starts the stream, and names a
// client only unmapped and without a zone.
func FuzzReadHeader(f *testing.F) {
	for _, seed := range []string{
		"PROXY TCP4 198.51.100.1 192.0.2.1 40000 443\r\nrest",
		"PROXY TCP6 2001:db8::1 2001:db8::2 40000 443\r\n",
		"PROXY UNKNOWN\r\n",
		v2(0x21, 0x11, block("198.51.100.1", "192.0.2.1")),
		v2(0x21, 0x21, block("2001:db8::1", "2001:db8::2", 0x04, 0x00, 0x01, 0xff)),
		v2(0x20, 0x00, nil),
		"GET / HTTP/1.1\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		br := bufio.NewReaderSize(r, v1Max)
		client, found, err := readHeader(br)
		consumed := len(data) - br.Buffered() - r.Len()
		a := client.Addr()
		switch {
		case consumed > 16+v2Max:
			t.Fatalf("consumed %d bytes", consumed)
		case err == nil && !found && consumed != 0:
			t.Fatalf("consumed %d bytes with no header", consumed)
		case client.IsValid() && (!found || a.Is4In6() || a.Zone() != ""):
			t.Fatalf("client %v, found %v", client, found)
		}
	})
}

// BenchmarkParseHost reads an address bare, as a forwarded client or the
// SCRAM throttle's peer comes, and with its port, as a socket peer does
func BenchmarkParseHost(b *testing.B) {
	for _, s := range []string{"192.0.2.1", "2001:db8::1", "192.0.2.1:40000", "[2001:db8::1]:40000"} {
		b.Run(s, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ParseHost(s)
			}
		})
	}
}

// BenchmarkRefuse is a refusal past its close, its WARN muted as all but one
// a minute are: a direct peer, a client a PROXY header names, and a client a
// trusted proxy forwards
func BenchmarkRefuse(b *testing.B) {
	p := &Policy{deny: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, rep: NewReporter(log.NewLogger(), "test", "acl")}
	p.rep.next.Store(math.MaxInt64)
	server, client := net.Pipe()
	client.Close()
	var direct net.Conn = remoteConn{server, net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:40000"))}
	proxied := &conn{Conn: remoteConn{server, net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:40000"))},
		client: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:40000"))}
	forwarded := netip.MustParseAddr("192.0.2.1")
	for _, c := range []struct {
		name   string
		refuse func()
	}{
		{"direct", func() { p.refuse(direct, &p.denied, "address rules") }},
		{"proxied", func() { p.refuse(proxied, &p.denied, "address rules") }},
		{"forwarded", func() { p.Forwarded(forwarded, "127.0.0.1:40000") }},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				c.refuse()
			}
		})
	}
}

// BenchmarkTable is a client's entry made, used and dropped: a capped
// connection's slot, taken at accept and released at close, and a rate
// client's first request, made again whenever it idles past its refill
func BenchmarkTable(b *testing.B) {
	conns, rate := NewTable(0, 0, 4, 0), NewTable(1, 1, 0, 0)
	client := Key(netip.MustParseAddr("192.0.2.1"))
	for _, c := range []struct {
		name string
		take func()
	}{
		{"connection", func() { conns.Take(client); conns.Release(client) }},
		{"rate-client", func() { rate.Take(client); delete(rate.clients, client.key) }},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				c.take()
			}
		})
	}
}

// BenchmarkTableFlood is a flood of new clients filling a rate table, swept
// once their buckets are whole; retained-B is the heap the emptied table keeps
func BenchmarkTableFlood(b *testing.B) {
	keys := make([]Client, maxClients)
	for i := range keys {
		keys[i] = Key(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 4: byte(i >> 8), 5: byte(i), 15: 1}))
	}
	flood := func() *Table {
		t := NewTable(1, 1, 0, 0)
		for _, k := range keys {
			t.Take(k)
		}
		t.sweep(time.Now().Add(2 * time.Second))
		return t
	}
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	b.ReportAllocs()
	for b.Loop() {
		flood()
	}
	t := flood()
	with := heap()
	runtime.KeepAlive(t)
	b.ReportMetric(float64(with-heap()), "retained-B")
}

func parseHeader(s string) (client netip.AddrPort, found bool, rest string, err error) {
	br := bufio.NewReaderSize(strings.NewReader(s), v1Max)
	client, found, err = readHeader(br)
	b, _ := io.ReadAll(br)
	return client, found, string(b), err
}

// v2 is a PROXY v2 header: version and command, family, then the block
func v2(cmd, fam byte, block []byte) string {
	h := append(slices.Clone(sigV2), cmd, fam, byte(len(block)>>8), byte(len(block)))
	return string(append(h, block...))
}

// block is a v2 address block from src:40000 to dst:443, then tlv
func block(src, dst string, tlv ...byte) []byte {
	b := append(netip.MustParseAddr(src).AsSlice(), netip.MustParseAddr(dst).AsSlice()...)
	return append(append(b, 0x9c, 0x40, 0x01, 0xbb), tlv...)
}

// listening runs p's listener over a fake one; dial connects a peer from
// addr:40000 and returns its end
func listening(t *testing.T, p *Policy) (net.Listener, func(addr string) net.Conn) {
	inner := &fakeListener{conns: make(chan net.Conn, 4)}
	ln := p.Listener(inner)
	t.Cleanup(func() { ln.Close() })
	return ln, func(addr string) net.Conn {
		server, client := net.Pipe()
		t.Cleanup(func() { client.Close() })
		inner.conns <- remoteConn{server, net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(addr), 40000))}
		return client
	}
}

func accept(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	got := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); got <- c }()
	select {
	case c := <-got:
		if c == nil {
			t.Fatal("Accept failed")
		}
		t.Cleanup(func() { c.Close() })
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("Accept returned nothing")
	}
	return nil
}

// closed waits for the listener to close peer's connection
func closed(t *testing.T, peer net.Conn) {
	t.Helper()
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the peer reads %v, want EOF", err)
	}
}

type fakeListener struct {
	net.Listener
	conns chan net.Conn
	once  sync.Once
}

func (f *fakeListener) Accept() (net.Conn, error) {
	if c, ok := <-f.conns; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}

func (f *fakeListener) Close() error { f.once.Do(func() { close(f.conns) }); return nil }

type remoteConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteConn) RemoteAddr() net.Addr { return c.remote }
