package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/42-UNIX-CLUB/ucdotweb/internal/store"
)

func signIn(t *testing.T, r *rig) (*http.Client, int) {
	t.Helper()
	c := client(t)
	resp, err := c.Get(r.app.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return c, resp.StatusCode
	}
	// a sign-in ends on "/", which this test server does not serve: ask /api/me instead
	me, err := c.Get(r.app.URL + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body(t, me), `"signed_in":true`) {
		return c, http.StatusOK
	}
	return c, http.StatusForbidden
}

func TestSignupOff(t *testing.T) {
	r := newRig(t, map[string]any{"login": "someone", "status": "active"})
	_ = r.db.SetFlag("test", "signup_off", true)
	if _, code := signIn(t, r); code != http.StatusServiceUnavailable {
		t.Fatalf("new user with signup_off: status %d, want 503", code)
	}
	if _, err := r.db.GetUser("clubroom-user-42"); err == nil {
		t.Fatal("the refused user was recorded")
	}
	_ = r.db.SetFlag("test", "signup_off", false)
	if _, code := signIn(t, r); code != http.StatusOK {
		t.Fatalf("signup open: status %d", code)
	}
	_ = r.db.SetFlag("test", "signup_off", true)
	if _, code := signIn(t, r); code != http.StatusOK {
		t.Fatalf("known user with signup_off: status %d, want 200", code)
	}
}

func TestSigninOffSparesAdministrators(t *testing.T) {
	r := newRig(t, map[string]any{"login": "someone", "status": "active"})
	if _, code := signIn(t, r); code != http.StatusOK {
		t.Fatal(code)
	}
	_ = r.db.SetFlag("test", "signin_off", true)
	if _, code := signIn(t, r); code != http.StatusServiceUnavailable {
		t.Fatalf("user with signin_off: status %d, want 503", code)
	}
	_ = r.db.SetGrant("test", "clubroom-user-42", "admin", true, "")
	if _, code := signIn(t, r); code != http.StatusOK {
		t.Fatalf("administrator with signin_off: status %d, want 200", code)
	}
	m := newRig(t, map[string]any{"login": "maintainer", "status": "active", "ft_linked": true}) // in AdminLogins, never seen
	_ = m.db.SetFlag("test", "signin_off", true)
	_ = m.db.SetFlag("test", "signup_off", true)
	if _, code := signIn(t, m); code != http.StatusOK {
		t.Fatalf("maintainer with both switches on: status %d, want 200", code)
	}
}

func TestAdminChangeNeedsRecentSignIn(t *testing.T) {
	old := float64(time.Now().Add(-time.Hour).Unix())
	r := newRig(t, map[string]any{"login": "someone", "status": "active", "auth_time": old})
	c, _ := signIn(t, r)
	_ = r.db.SetGrant("test", "clubroom-user-42", "admin", true, "")
	var v any
	if code := getJSON(t, c, r, "/api/admin/flags", &v); code != http.StatusOK {
		t.Fatalf("read with an old sign-in: status %d, want 200", code)
	}
	code, b := post(t, c, r, "/api/admin/flag", `{"name":"proxy_off","on":true}`)
	if code != http.StatusUnauthorized || !strings.Contains(b, `"reauth"`) || !strings.Contains(b, "/auth/login?reauth=1") || r.db.Flag("proxy_off") {
		t.Fatalf("change with an hour-old sign-in: %d %s", code, b)
	}
	r.srv.AdminFresh = 2 * time.Hour
	if code, b := post(t, c, r, "/api/admin/flag", `{"name":"proxy_off","on":true}`); code != http.StatusNoContent {
		t.Fatalf("within AdminFresh: %d %s", code, b)
	}
}

func TestReauthAsksProviderForRealSignIn(t *testing.T) {
	r := newRig(t, map[string]any{"status": "active"})
	c := noFollow(client(t))
	resp, err := c.Get(r.app.URL + "/auth/login?reauth=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	u, _ := url.Parse(resp.Header.Get("Location"))
	if q := u.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "0" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize URL %s", u)
	}
	resp, _ = c.Get(r.app.URL + "/auth/login")
	resp.Body.Close()
	if u, _ := url.Parse(resp.Header.Get("Location")); u.Query().Has("prompt") {
		t.Fatalf("plain login asked for prompt: %s", u)
	}
}

func TestMemberFollowsFtActive(t *testing.T) {
	for _, c := range []struct {
		claims map[string]any
		member bool
	}{
		{map[string]any{"login": "x", "status": "active", "ft_linked": true, "ft_active": true}, true},
		{map[string]any{"login": "x", "status": "active", "ft_linked": true, "ft_active": false}, false}, // blackholed, for example
		{map[string]any{"login": "x", "status": "active", "ft_linked": true}, true},                      // no claim yet: active
		{map[string]any{"login": "x", "status": "active", "ft_active": true}, false},                     // not linked
	} {
		r := newRig(t, c.claims)
		cl, _ := signIn(t, r)
		resp, _ := cl.Get(r.app.URL + "/api/me")
		got := strings.Contains(body(t, resp), `"member":true`)
		if got != c.member {
			t.Errorf("claims %v: member %v, want %v", c.claims, got, c.member)
		}
	}
	r := newRig(t, map[string]any{"login": "x", "status": "active", "ft_linked": true, "ft_active": false})
	cl, _ := signIn(t, r)
	_ = r.db.SetGrant("test", "clubroom-user-42", "member", true, "") // an administrator's grant still counts
	resp, _ := cl.Get(r.app.URL + "/api/me")
	if !strings.Contains(body(t, resp), `"member":true`) {
		t.Fatal("an administrator's member grant lost to ft_active false")
	}
}

func TestAdminCaps(t *testing.T) {
	r, c := adminRig(t)
	if code, _ := post(t, c, r, "/api/admin/caps", `{"service":"relay"}`); code != http.StatusBadRequest {
		t.Fatal("cap without bytes_per_day accepted")
	}
	if code, b := post(t, c, r, "/api/admin/caps", `{"service":"relay","bytes_per_day":50000000000}`); code != http.StatusNoContent {
		t.Fatalf("set cap: %d %s", code, b)
	}
	var out struct {
		Caps map[string]float64 `json:"caps"`
	}
	if getJSON(t, c, r, "/api/admin/caps", &out); out.Caps["relay"] != 5e10 || out.Caps["proxy"] != 0 {
		t.Fatalf("caps %v", out.Caps)
	}
}

func TestCheckOrigin(t *testing.T) {
	for _, s := range []string{"https://dux.ensui.dev", "http://127.0.0.1:8090", "https://example.org:8443"} {
		if err := CheckOrigin(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range []string{"https://dux.ensui.dev/", "https://dux.ensui.dev/app", "dux.ensui.dev", "ftp://x.org",
		"https://", "https://x.org?", "https://x.org#", "https://user@x.org", "https://Dux.Ensui.dev", "https://x.org:443", "http://x.org:80", ""} {
		if err := CheckOrigin(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestStaticAndSecurityTxt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/index.html", []byte("<p>os</p>"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(t.TempDir()+"/test.db", make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &Server{DB: db, StaticDir: dir, AbuseContact: "mailto:abuse@ucos.ensui.dev"}
	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<p>os</p>") || rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("static /: %d %q csp %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Security-Policy"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/security.txt", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Contact: mailto:abuse@ucos.ensui.dev") || !strings.Contains(rec.Body.String(), "Expires: ") {
		t.Fatalf("security.txt: %d %q", rec.Code, rec.Body.String())
	}
	if err := os.Mkdir(dir+"/sub", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/.secret", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/sub/", "/.secret"} { // no listing, no dot files
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 404 {
			t.Errorf("static %s: %d, want 404", p, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	(&Server{DB: db}).Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 404 {
		t.Fatalf("no static folder: / answered %d, want 404", rec.Code)
	}
}

// A request carrying X-UCOS-Proxy outside /proxy/ is one whose address changed on the way
// (decided 2026-11-27): refused before any route, with a log row under the account.
func TestStrayProxyHeaderRefused(t *testing.T) {
	r := newRig(t, map[string]any{"login": "x", "status": "active", "ft_linked": true})
	c, _ := signIn(t, r)
	req, _ := http.NewRequest("GET", r.app.URL+"/api/me", nil)
	req.Header.Set("X-UCOS-Proxy", "1")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got := body(t, resp)
	if resp.StatusCode != 400 || resp.Header.Get("X-UCOS-Proxy-Refused") != "bad-path" || strings.Contains(got, "signed_in") {
		t.Fatalf("GET /api/me with the proxy header: %d %q %s", resp.StatusCode, resp.Header.Get("X-UCOS-Proxy-Refused"), got)
	}
	req, _ = http.NewRequest("POST", r.app.URL+"/auth/logout", nil)
	req.Header.Set("Origin", r.app.URL)
	req.Header.Set("X-UCOS-Proxy", "1")
	resp, _ = c.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("POST /auth/logout with the proxy header: %d", resp.StatusCode)
	}
	resp, _ = c.Get(r.app.URL + "/api/me") // still signed in: the logout never ran
	if me := body(t, resp); !strings.Contains(me, `"signed_in":true`) {
		t.Fatalf("after the refused logout: %s", me)
	}
	var subject string
	var rows int
	r.db.QueryRow(`SELECT count(*) FROM conn_log WHERE outcome = 'proxy header outside /proxy/'`, &rows)
	r.db.QueryRow(`SELECT subject FROM conn_log WHERE outcome = 'proxy header outside /proxy/' LIMIT 1`, &subject)
	if rows != 2 || subject != "clubroom-user-42" {
		t.Errorf("log: %d rows, subject %q", rows, subject)
	}
	var l minuteLimit
	now := time.Now()
	n := 0
	for i := 0; i < 50; i++ {
		if l.allow(now) {
			n++
		}
	}
	if n != 10 || !l.allow(now.Add(time.Minute)) {
		t.Errorf("log limit let %d of 50 through, or did not reset", n)
	}
}
