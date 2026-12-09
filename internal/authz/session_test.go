package authz

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// Only a live session's token names its user: an unknown, misshapen or ended
// token names no one, and an ended session leaves the table
func TestOnlyALiveSessionNamesItsUser(t *testing.T) {
	s := newSessions(time.Hour)
	token, _ := s.issue("edge-01")
	if user, ok := s.user(token); !ok || user != "edge-01" {
		t.Fatalf("live token names %q, %v", user, ok)
	}
	for name, other := range map[string]string{
		"unknown": strings.Repeat("A", tokenLen), "longer": token + "A", "shorter": token[1:],
		"case": strings.ToUpper(token), "huge": strings.Repeat(token, 1<<14),
	} {
		if other == token {
			continue // a token without lower case letters
		}
		if user, ok := s.user(other); ok {
			t.Errorf("%s token names %q", name, user)
		}
	}
	s.end(token)
	if _, ok := s.user(token); ok {
		t.Fatal("an ended session still names its user")
	}
	s.lifetime = 10 * time.Millisecond
	short, _ := s.issue("edge-02")
	time.Sleep(20 * time.Millisecond)
	if _, ok := s.user(short); ok || len(s.live) != 0 || len(s.byUser) != 0 {
		t.Fatalf("an expired session stayed: %v, %d sessions, %d users", ok, len(s.live), len(s.byUser))
	}
}

// A full table refuses a login only while every session in it is live, one
// opened after the table was last scanned included
func TestFullSessionTableForgetsEndedSessions(t *testing.T) {
	s := newSessions(time.Hour)
	for i := range maxSessions - 2 {
		s.issue(strconv.Itoa(i % 32))
	}
	s.lifetime = -time.Second // ended on arrival
	s.issue("u")
	s.issue("u")
	s.lifetime = time.Hour
	if _, ok := s.issue("u"); !ok { // the scan drops both ended sessions
		t.Fatal("a full table kept its ended sessions")
	}
	s.lifetime = 250 * time.Millisecond
	if _, ok := s.issue("u"); !ok {
		t.Fatal("a table with room refused a session")
	}
	s.lifetime = time.Hour
	if _, ok := s.issue("u"); ok {
		t.Fatal("a table full of live sessions took another")
	}
	time.Sleep(260 * time.Millisecond)
	if _, ok := s.issue("u"); !ok {
		t.Fatal("a full table kept a session that ended after its last scan")
	}
}

// One user's sessions hold at most a sixteenth of the table: past it that
// user's logins are refused, another's taken, and its ended ones make room
func TestOneUserHoldsAShareOfTheSessions(t *testing.T) {
	s := newSessions(time.Hour)
	for range sessionShare - 1 {
		s.issue("busy")
	}
	s.lifetime = 100 * time.Millisecond
	s.issue("busy")
	s.lifetime = time.Hour
	if _, ok := s.issue("busy"); ok {
		t.Fatal("a user past its share was taken")
	}
	if _, ok := s.issue("quiet"); !ok {
		t.Fatal("another user was refused")
	}
	time.Sleep(150 * time.Millisecond)
	if _, ok := s.issue("busy"); !ok {
		t.Fatal("a user's ended session kept its share full")
	}
}

// A token of another length is refused before it is hashed: a cookie may be
// as long as the request header
func TestMisshapenTokenCostsNothing(t *testing.T) {
	s := newSessions(time.Hour)
	huge := strings.Repeat("A", 1<<16)
	if n := testing.AllocsPerRun(10, func() { s.user(huge); s.end(huge) }); n != 0 {
		t.Fatalf("a misshapen token costs %v allocations", n)
	}
}
