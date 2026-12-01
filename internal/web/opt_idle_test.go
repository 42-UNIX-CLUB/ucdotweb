package web

import (
	"net/url"
	"testing"

	"github.com/42-UNIX-CLUB/ucdotweb/internal/session"
)

// Second read: a session ends after 30 idle minutes, and "idle" is measured by HTTP requests
// that carry the cookie (session.Get touches it). The relay's re-check every 5 seconds reads
// the session with GetByHash, which does not touch it. So a member whose only activity is an
// open relay socket, however busy, is cut off 30 minutes after their last API request.
// The test stands in for the half hour by moving last_seen back in the table, while the
// re-check has been running all along.
func TestOptRelayActivityKeepsTheSessionAlive(t *testing.T) {
	r := newRig(t, map[string]any{"login": "x", "status": "active", "ft_linked": true})
	c, _ := signIn(t, r)
	u, _ := url.Parse(r.app.URL)
	var sid string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == "ucdotweb" {
			sid = session.IDHash(ck.Value)
		}
	}
	if sid == "" {
		t.Fatal("no session cookie")
	}
	// two stretches of 29 minutes with no API request, the re-check running in between: an
	// open socket keeps the session alive, though 58 minutes passed without a request
	for i := 0; i < 2; i++ {
		r.db.Exec(`UPDATE sessions SET last_seen = last_seen - 1740`)
		if err := r.srv.CheckRelay("clubroom-user-42", sid, true); err != nil {
			t.Fatalf("re-check after stretch %d: %v", i+1, err)
		}
	}
	// an open socket with no traffic does not count: its re-checks pass while the session
	// lives, but 31 minutes of them end it
	r.db.Exec(`UPDATE sessions SET last_seen = last_seen - 1740`)
	if err := r.srv.CheckRelay("clubroom-user-42", sid, false); err != nil {
		t.Fatalf("idle re-check within the half hour: %v", err)
	}
	r.db.Exec(`UPDATE sessions SET last_seen = last_seen - 120`)
	if err := r.srv.CheckRelay("clubroom-user-42", sid, false); err == nil {
		t.Errorf("an idle socket kept the session alive past 30 minutes")
	}
}
