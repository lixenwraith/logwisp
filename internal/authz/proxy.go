package authz

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/netacl"

	"github.com/lixenwraith/auth"
)

// SessionCookie carries a browser's token in proxy mode
const SessionCookie = "logwisp_session"

// Logged-out tokens remembered until they expire, a sixteenth for each user:
// one account's logins, which a success refunds, cannot take the whole list
const (
	maxRevoked = 65536
	userShare  = maxRevoked / 16
)

// proxyMode is an http sink behind TLS-terminating reverse proxies: only they
// may connect, X-Forwarded-For names the client, logins are unbound (logwisp
// holds no certificate the browser sees) and sessions may be cookies.
type proxyMode struct {
	trusted   []netip.Prefix
	plaintext bool // no tls on the hop from the proxies
	mu        sync.Mutex
	revoked   map[[32]byte]revocation
	byUser    map[string]int // revoked tokens a user holds
	firstOut  time.Time      // no revoked token expires before; a full list is not rescanned until then
}

type revocation struct {
	until time.Time
	user  string
}

func parseProxies(entries []string) (*proxyMode, error) {
	m := &proxyMode{}
	for _, e := range entries {
		prefix, err := config.ParsePrefix(e, "tcp")
		if err != nil {
			return nil, fmt.Errorf("auth: trusted_proxies entry %q: %w", e, err)
		}
		m.trusted = append(m.trusted, prefix.Masked())
	}
	return m, nil
}

func (m *proxyMode) trusts(addr netip.Addr) bool {
	return slices.ContainsFunc(m.trusted, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// exposedHop reports a plaintext hop from a proxy that may be on another host
func (m *proxyMode) exposedHop() bool {
	return m.plaintext && slices.ContainsFunc(m.trusted, func(p netip.Prefix) bool { return !p.Addr().IsLoopback() })
}

// client is the rightmost X-Forwarded-For hop that is not a trusted proxy:
// hops to its left come from the client and prove nothing. When every hop is
// trusted, the client sits inside a proxy range and the leftmost hop is it.
// The walk stops there, so a client padding the header costs nothing more.
func (m *proxyMode) client(peer string, h http.Header) (netip.Addr, error) {
	if addr, ok := netacl.ParseHost(peer); !ok || !m.trusts(addr) {
		return netip.Addr{}, fmt.Errorf("%s is not a trusted proxy", peer)
	}
	https := false
	for _, v := range h.Values("X-Forwarded-Proto") {
		for e := range strings.SplitSeq(v, ",") {
			if e = strings.TrimSpace(e); e == "" {
				continue
			} else if !strings.EqualFold(e, "https") {
				return netip.Addr{}, fmt.Errorf("proxy forwarded X-Forwarded-Proto %.64q; sessions need https", e)
			}
			https = true
		}
	}
	if !https {
		return netip.Addr{}, errors.New("proxy forwarded no X-Forwarded-Proto; sessions need https")
	}
	var client netip.Addr
	hops := h.Values("X-Forwarded-For")
	for i := len(hops) - 1; i >= 0; i-- {
		for rest := hops[i]; rest != ""; {
			j := strings.LastIndexByte(rest, ',')
			hop := strings.TrimSpace(rest[j+1:])
			rest = rest[:max(j, 0)]
			if hop == "" {
				continue
			}
			// A zone names a link of the host that wrote the hop, none here,
			// and its text, any length, would reach sessions and the log
			addr, ok := netacl.ParseHost(hop)
			if !ok || addr.Zone() != "" {
				return netip.Addr{}, fmt.Errorf("malformed X-Forwarded-For hop %.64q", hop)
			}
			if client = addr; !m.trusts(addr) {
				return addr, nil
			}
		}
	}
	if !client.IsValid() {
		return netip.Addr{}, errors.New("proxy sent no client address in X-Forwarded-For")
	}
	return client, nil
}

func (m *proxyMode) revoke(token, user string, until time.Time) bool {
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.revoked[key]; ok {
		return true // a repeated logout: the token needs no room, or a scan
	}
	if m.revoked == nil {
		m.revoked, m.byUser = make(map[[32]byte]revocation), make(map[string]int)
	}
	full := func() bool { return len(m.revoked) >= maxRevoked || m.byUser[user] >= userShare }
	if full() && now.After(m.firstOut) {
		m.firstOut = until
		for k, r := range m.revoked {
			if now.After(r.until) {
				delete(m.revoked, k)
				if m.byUser[r.user]--; m.byUser[r.user] == 0 {
					delete(m.byUser, r.user)
				}
			} else if r.until.Before(m.firstOut) {
				m.firstOut = r.until
			}
		}
	}
	if full() {
		return false
	}
	m.revoked[key] = revocation{until, user}
	m.byUser[user]++
	if until.Before(m.firstOut) {
		m.firstOut = until
	}
	return true
}

func (m *proxyMode) isRevoked(token string) bool {
	key := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.revoked[key]
	return ok
}

// BehindProxy reports proxy mode (auth.trusted_proxies on an http sink)
func (p *Policy) BehindProxy() bool {
	return p != nil && p.listener != nil && p.listener.proxy != nil
}

// ClientAddr is the address throttling, sessions and logs name: the socket
// peer, or in proxy mode the forwarded client. A proxy-mode request from an
// untrusted peer, one the proxy did not receive over https, or one for a
// client the acl rules refuse, is refused.
func (p *Policy) ClientAddr(r *http.Request) (string, error) {
	peer := remoteIP(r.RemoteAddr)
	if !p.BehindProxy() {
		return peer, nil
	}
	addr, err := p.listener.proxy.client(peer, r.Header)
	if err != nil {
		p.rejected.Add(1)
		return "", fmt.Errorf("%w: %w", ErrRefused, err)
	}
	if err := p.acl.Forwarded(addr, r.RemoteAddr); err != nil {
		return "", fmt.Errorf("%w: %w", ErrRefused, err)
	}
	return addr.String(), nil
}

// presentedToken is the bearer token or, in proxy mode, the session cookie.
// There another scheme, such as the site's own Basic auth, leaves the cookie
// in charge.
func (p *Policy) presentedToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if scheme, _, _ := strings.Cut(h, " "); p.BehindProxy() && !strings.EqualFold(scheme, "Bearer") {
		h = ""
	}
	if h != "" {
		token, err := auth.ParseBearerToken(h)
		if err != nil {
			return "", errors.New("malformed bearer token")
		}
		return token, nil
	}
	if p.BehindProxy() {
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
			return c.Value, nil
		}
	}
	return "", errors.New("no bearer token")
}

// sessionCookie sets no Path: it defaults to the directory of /auth, which is
// the mount point behind any proxy prefix, so stream and status receive it.
func sessionCookie(token string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: SessionCookie, Value: token, MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

// logout clears the cookie and revokes a valid presented token until it
// expires. It answers on /auth itself: a clearing cookie set from another path
// would default to another Path and miss the login cookie.
func (p *Policy) logout(w http.ResponseWriter, r *http.Request) error {
	l := p.listener
	http.SetCookie(w, sessionCookie("", -1))
	token, err := p.presentedToken(r)
	var user string
	if err == nil {
		user, _, err = l.tokens.ValidateToken(token)
	}
	if err == nil && !l.proxy.revoke(token, user, time.Now().Add(l.lifetime)) {
		l.busy.Add(1)
		writeJSON(w, http.StatusServiceUnavailable, authStep{Error: "busy"})
		return fmt.Errorf("auth: logout revocation list full for %q; the token stays valid until it expires", user)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
