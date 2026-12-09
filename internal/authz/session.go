package authz

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// Live sessions an HTTP listener holds, a sixteenth for each user: one
// account's logins, which a success refunds, cannot take the whole table
const (
	maxSessions  = 65536
	sessionShare = maxSessions / 16
	tokenBytes   = 32
)

// tokenLen is a token's length, tokenBytes in unpadded base64url; user refuses
// any other, so tokens are not rand.Text, which may grow longer
var tokenLen = base64.RawURLEncoding.EncodedLen(tokenBytes)

// sessions are an HTTP listener's bearer tokens, opaque and random, held only
// by their SHA-256 so the table holds none a reader could present. A listener
// instance owns it, so a rebuild ends every session.
type sessions struct {
	lifetime time.Duration
	mu       sync.Mutex
	live     map[[32]byte]session
	byUser   map[string]int // sessions a user holds
	firstOut time.Time      // none ends before; a full table is not rescanned until then
}

// session ends at a monotonic time: a step of the wall clock neither extends
// nor shortens it
type session struct {
	user  string
	until time.Time
}

func newSessions(lifetime time.Duration) *sessions {
	return &sessions{lifetime: lifetime, live: make(map[[32]byte]session), byUser: make(map[string]int)}
}

// issue opens a session for user and returns its token, or false while the
// table, or the user's share of it, holds only live sessions
func (s *sessions) issue(user string) (string, bool) {
	raw := make([]byte, tokenBytes)
	rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now()
	until := now.Add(s.lifetime)
	s.mu.Lock()
	defer s.mu.Unlock()
	full := func() bool { return len(s.live) >= maxSessions || s.byUser[user] >= sessionShare }
	if full() && !now.Before(s.firstOut) {
		s.firstOut = until
		for key, r := range s.live {
			if !now.Before(r.until) {
				s.drop(key, r)
			} else if r.until.Before(s.firstOut) {
				s.firstOut = r.until
			}
		}
	}
	if full() {
		return "", false
	}
	if len(s.live) == 0 || until.Before(s.firstOut) {
		s.firstOut = until
	}
	s.live[sha256.Sum256([]byte(token))] = session{user, until}
	s.byUser[user]++
	return token, true
}

// user is the user of the live session a token names. A token of another
// length is refused unhashed: a cookie may be of any length.
func (s *sessions) user(token string) (string, bool) {
	if len(token) != tokenLen {
		return "", false
	}
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.live[key]
	if !ok {
		return "", false
	}
	if !now.Before(r.until) {
		s.drop(key, r)
		return "", false
	}
	return r.user, true
}

// end closes the session a token names, if any
func (s *sessions) end(token string) {
	if len(token) != tokenLen {
		return
	}
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.live[key]; ok {
		s.drop(key, r)
	}
}

func (s *sessions) drop(key [32]byte, r session) {
	delete(s.live, key)
	if s.byUser[r.user]--; s.byUser[r.user] == 0 {
		delete(s.byUser, r.user)
	}
}
