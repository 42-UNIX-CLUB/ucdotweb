// Package web is the platform's HTTP surface for the browser: sign-in through the identity
// provider (backend for frontend), sign-out, and the current user. The proxy, the relay and
// the admin API attach here too.
package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/42-UNIX-CLUB/ucdotweb/internal/oidc"
	"github.com/42-UNIX-CLUB/ucdotweb/internal/relay"
	"github.com/42-UNIX-CLUB/ucdotweb/internal/safety"
	"github.com/42-UNIX-CLUB/ucdotweb/internal/session"
	"github.com/42-UNIX-CLUB/ucdotweb/internal/store"
)

// Server holds what the handlers need.
type Server struct {
	Provider *oidc.Provider
	Sessions *session.Store
	Origin   string // our own origin, for example https://dux.ensui.dev; checked on state changes
	Log      *log.Logger
	DB       *store.DB
	// AdminLogins are the 42 logins of the maintainers, who are administrators from their
	// first sign-in ("The admins are the maintainers"). Compared case-insensitively, and only
	// for an account whose 42 account is linked (isMaintainer).
	AdminLogins []string
	// Proxy handles /proxy/; nil leaves the route out.
	Proxy http.Handler
	// Relay handles /relay and Minter signs its tokens; nil leaves both out.
	Relay  http.Handler
	Minter *relay.Minter
	// AdminFresh is how recently an administrator must have signed in to make a change
	// (decided: 15 minutes, the default when zero).
	AdminFresh time.Duration
	// AdminSecondFactor holds back admin rights (the admin API and root in the OS) from a
	// sign-in whose amr claim does not list "otp" (decided 2026-11-29: admins need a second
	// factor once the Clubroom says which factors were used). Off until it does.
	AdminSecondFactor bool
	// Safety is the safety watcher; nil makes GET /api/admin/safety answer 503.
	Safety *safety.Watcher
	// StaticDir, when set, is served at / for every path no route takes: the OS's dist
	// folder, so one process gives one origin for local tests. Production puts Caddy in front
	// instead (DEPLOY.md). Empty: nothing is served at /.
	StaticDir string
	// AbuseContact, when set (for example mailto:abuse@ucos.ensui.dev), is published at
	// /.well-known/security.txt.
	AbuseContact string

	strayLog minuteLimit // log rows for requests refused by strayProxy
	// BundleDir holds device-transfer bundles, one file each; empty leaves /api/bundles out.
	BundleDir string
	bundles   bundleState
	signins   usedStates // pending sign-ins already completed (pending.go)
}

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.logout)
	mux.HandleFunc("GET /api/me", s.me)
	s.adminRoutes(mux)
	s.allowlistRoutes(mux)
	s.safetyRoutes(mux)
	s.bundleRoutes(mux)
	if s.AbuseContact != "" {
		mux.HandleFunc("GET /.well-known/security.txt", s.securityTxt(time.Now().AddDate(0, 0, 180).Truncate(time.Second)))
	}
	if s.StaticDir != "" {
		mux.Handle("/", staticHeaders(http.FileServer(plainDir{http.Dir(s.StaticDir)})))
	}
	if s.Proxy != nil {
		mux.Handle("/proxy/", s.Proxy)
	}
	if s.Relay != nil && s.Minter != nil {
		mux.HandleFunc("POST /api/relay-token", s.relayToken)
		mux.Handle("GET /relay", s.Relay)
	}
	return securityHeaders(s.strayProxy(mux))
}

// strayProxy refuses a request that carries X-UCOS-Proxy outside /proxy/ (decided
// 2026-11-28). The OS host sets that header only on proxy requests, so such a request is one
// whose address was changed on the way, as when "/proxy/../api/me" is normalised to
// "/api/me" by the browser. Refused before any route sees it, with a log row (at most 10 a
// minute for the whole server, so a flood cannot fill the log).
func (s *Server) strayProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-UCOS-Proxy") == "" || strings.HasPrefix(r.URL.Path, "/proxy/") {
			next.ServeHTTP(w, r)
			return
		}
		if s.strayLog.allow(time.Now()) {
			subject := ""
			if s.Sessions != nil {
				if d := s.Sessions.Peek(r); d != nil {
					subject = d.Subject
				}
			}
			path := r.URL.Path
			if len(path) > 200 {
				path = strings.ToValidUTF8(path[:200], "") // a cut may split a character
			}
			if err := s.DB.LogConn(subject, "proxy", path, 0, "proxy header outside /proxy/"); err != nil && s.Log != nil {
				s.Log.Printf("log: %v", err)
			}
		}
		w.Header().Set("X-UCOS-Proxy-Refused", "bad-path")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Bad host or path.", http.StatusBadRequest)
	})
}

// minuteLimit lets at most 10 events through in each minute.
type minuteLimit struct {
	mu    sync.Mutex
	start time.Time
	n     int
}

func (l *minuteLimit) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= time.Minute {
		l.start, l.n = now, 0
	}
	l.n++
	return l.n <= 10
}

// login sends the browser to the provider. It writes no database row and leaves any current
// session alone: the pending sign-in goes into a sealed cookie (pending.go), and the current
// session is replaced only when the callback succeeds. So a link to /auth/login cannot sign
// anyone out.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var extra url.Values
	if r.URL.Query().Get("reauth") == "1" {
		// ask the provider for a real new sign-in, not a silent one from its own session
		extra = url.Values{"prompt": {"login"}, "max_age": {"0"}}
	}
	to, pd := s.Provider.StartWith(extra)
	v, err := s.sealPending(pendingSignIn{State: pd.State, Nonce: pd.Nonce, Verifier: pd.Verifier,
		Created: pd.Created, Expires: pd.Created.Add(pendingLife)})
	if err != nil {
		s.Log.Printf("sign-in: sealing the pending sign-in failed: %v", err)
		http.Error(w, "Sign-in failed. Try again later.", http.StatusInternalServerError)
		return
	}
	s.setPendingCookie(w, v, int(pendingLife.Seconds()))
	http.Redirect(w, r, to, http.StatusFound)
}

// callback completes a sign-in. Every refusal leaves the current session, if any, as it was.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	pd, ok := s.takePending(w, r)
	if !ok {
		http.Error(w, "No sign-in in progress. Start again.", http.StatusBadRequest)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		http.Error(w, "The identity provider refused the sign-in.", http.StatusForbidden)
		return
	}
	ident, err := s.Provider.Finish(r.Context(), pd.oidc(), r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		s.Log.Printf("sign-in failed: %v", err)
		http.Error(w, "Sign-in failed. Start again.", http.StatusForbidden)
		return
	}
	if !s.signins.use(pd.State, pd.Expires, time.Now()) {
		s.Log.Printf("sign-in failed: a pending sign-in was used twice")
		http.Error(w, "Sign-in failed. Start again.", http.StatusForbidden)
		return
	}
	if status, _ := ident.Claims["status"].(string); status != "" && status != "active" {
		s.dropSessionOf(w, r, ident.Subject) // the provider has just said this account may not use us
		http.Error(w, "This account is not active.", http.StatusForbidden)
		return
	}
	login, _ := ident.Claims["login"].(string)
	maintainer := s.isMaintainer(ident.Claims)
	prev, errPrev := s.DB.GetUser(ident.Subject)
	isNew := errPrev != nil
	if s.DB.Flag("signin_off") && !maintainer && (isNew || !prev.AdminGrant) {
		// administrators stay exempt, or nobody could turn the switch back off
		http.Error(w, "Sign-in is switched off for now. Try again later.", http.StatusServiceUnavailable)
		return
	}
	if isNew && s.DB.Flag("signup_off") && !maintainer {
		http.Error(w, "This platform is not taking new accounts for now. Try again later.", http.StatusServiceUnavailable)
		return
	}
	// the name shown in the admin views and /api/me: the 42 login when linked, else the
	// Clubroom's own name (preferred_username). Display only: the bootstrap reads "login"
	// together with ft_linked (isMaintainer), never this. The admin views mark the name as a
	// Clubroom name unless it is a linked 42 login (a "login" claim and ft_linked true): the
	// same test isMaintainer uses, so nothing else is shown as a 42 login.
	display := login
	if display == "" {
		display, _ = ident.Claims["preferred_username"].(string)
	}
	clubroomName := display != "" && !(login != "" && truthy(ident.Claims["ft_linked"]))
	u, err := s.DB.SeenUser(ident.Subject, display, clubroomName)
	if err != nil {
		s.Log.Printf("sign-in: recording the user failed: %v", err)
		http.Error(w, "Sign-in failed. Try again later.", http.StatusInternalServerError)
		return
	}
	if u.Banned {
		s.dropSessionOf(w, r, ident.Subject)
		http.Error(w, "This account is suspended on this platform.", http.StatusForbidden)
		return
	}
	if maintainer && !u.AdminGrant {
		if err := s.DB.SetGrant("bootstrap", u.Subject, "admin", true, "maintainer by 42 login"); err != nil {
			s.Log.Printf("admin bootstrap failed: %v", err)
		}
	}
	// a new session id at the change of privilege (no fixation); the current session, if
	// any, is dropped only now
	oldID, _ := s.Sessions.Get(r)
	s.Sessions.Put(w, oldID, session.Data{Subject: ident.Subject, Claims: ident.Claims,
		RefreshToken: ident.RefreshToken, SignedInAt: time.Now()})
	http.Redirect(w, r, "/", http.StatusFound)
}

// dropSessionOf ends the browser's current session if it belongs to subject. A failed
// sign-in otherwise leaves the current session alone (decided: login must not sign out), but
// when the provider or a ban says this very account may not be here, its session goes too.
func (s *Server) dropSessionOf(w http.ResponseWriter, r *http.Request, subject string) {
	if id, d := s.Sessions.Get(r); id != "" && d != nil && d.Subject == subject {
		s.Sessions.Delete(w, id)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "Cross-site request refused.", http.StatusForbidden)
		return
	}
	if id, _ := s.Sessions.Get(r); id != "" {
		s.Sessions.Delete(w, id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// Me answers what the page needs to know: signed in or not, and the role flags.
// The pseudonymous subject is not sent: the page does not need it.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"signed_in": false}
	if v, ok := s.viewer(r); ok {
		out = map[string]any{"signed_in": true, "login": v.Login, "member": v.Member, "admin": v.Admin}
		if v.AdminHeld != "" {
			out["admin_held"] = v.AdminHeld
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// CheckOrigin reports whether s is an origin as browsers send it in the Origin header:
// scheme and host (with an optional port) and nothing else, such as "https://example.org".
// A trailing slash or a path would make every Origin comparison fail without a word.
func CheckOrigin(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return errors.New("want http:// or https:// and a host, like https://example.org")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(s, "?") || strings.HasSuffix(s, "#") {
		return errors.New("want only the scheme and host, with no slash, path, query or fragment at the end")
	}
	if strings.ToLower(s) != s {
		return errors.New("write it in lower case, as browsers send it")
	}
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		return errors.New("leave out the default port, as browsers do in the Origin header")
	}
	return nil
}

// sameOrigin requires a state-changing request to come from our own pages: an Origin header
// equal to ours (browsers send it on POST), plus the SameSite cookie as a second line.
func (s *Server) sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == s.Origin
}

func truthy(v any) bool { b, _ := v.(bool); return b }

// Viewer is the signed-in user with the roles that apply now.
type Viewer struct {
	Subject, Login string
	Member, Admin  bool
	// AdminHeld names why an admin grant gives no admin rights in this session, so the page
	// can say what to do (decided 2026-12-01). Today only "second-factor": the sign-in used
	// no code while AdminSecondFactor is on. Empty when the user has no grant or has the rights.
	AdminHeld string
	// AuthAt is when the user last really signed in: the provider's auth_time when it sends
	// one, otherwise when this platform's session began.
	AuthAt time.Time
}

// fromData computes the viewer of a session's data.
func (s *Server) fromData(d *session.Data) (Viewer, bool) {
	if d == nil || d.Subject == "" {
		return Viewer{}, false
	}
	u, err := s.DB.GetUser(d.Subject)
	if err != nil || u.Banned {
		return Viewer{}, false
	}
	linked := truthy(d.Claims["ft_linked"])
	if linked && !ftActive(d.Claims) {
		linked = false // the member role from a 42 link lasts while the 42 account is active
	}
	authAt := d.SignedInAt
	if at, ok := d.Claims["auth_time"].(float64); ok && at > 0 {
		authAt = time.Unix(int64(at), 0)
	}
	admin := u.AdminGrant && (!s.AdminSecondFactor || usedOTP(d.Claims))
	held := ""
	if u.AdminGrant && !admin {
		held = "second-factor"
	}
	return Viewer{Subject: u.Subject, Login: u.Login, Member: u.MemberGrant || linked, Admin: admin, AdminHeld: held, AuthAt: authAt}, true
}

// usedOTP says whether the sign-in used a second factor: the amr claim (RFC 8176) lists
// "otp". The Clubroom lists it for an authenticator code and for a recovery code.
func usedOTP(claims map[string]any) bool {
	list, _ := claims["amr"].([]any)
	for _, m := range list {
		if m == "otp" {
			return true
		}
	}
	return false
}

// ftActive reads the Clubroom's claim ft_active: whether the linked 42 account is still
// active (decided: the member role from a 42 link follows the 42 account's own state, since
// 42 has no fixed school year). The Clubroom decides it from 42's data (cursus, blackhole).
// A missing claim counts as active until the Clubroom sends it, so nobody loses the role
// before then; change the last line to "return false" to refuse instead.
// The claim is read at sign-in: a change at 42 shows at the next sign-in (12 hours at most).
func ftActive(claims map[string]any) bool {
	v, ok := claims["ft_active"].(bool)
	if ok {
		return v
	}
	return true
}

// CheckRelay is the relay's re-check: the session still exists, belongs to the subject,
// and the user is a member and not banned. A socket that carried traffic since the last
// check counts as activity; an idle one does not keep the session alive.
func (s *Server) CheckRelay(subject, sidHash string, active bool) error {
	read := s.Sessions.GetByHash
	if active {
		read = s.Sessions.KeepAlive
	}
	d, ok := read(sidHash)
	if !ok {
		return errors.New("signed out")
	}
	v, ok := s.fromData(d)
	switch {
	case !ok:
		return errors.New("account not allowed")
	case v.Subject != subject:
		return errors.New("token does not match the session")
	case !v.Member:
		return errors.New("members only")
	}
	return nil
}

// relayToken mints a 5-minute relay token for a member. POST from our own pages only.
func (s *Server) relayToken(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "Cross-site request refused.", http.StatusForbidden)
		return
	}
	id, d := s.Sessions.Get(r)
	v, ok := s.fromData(d)
	if !ok {
		http.Error(w, "Sign in first.", http.StatusUnauthorized)
		return
	}
	if !v.Member {
		http.Error(w, "The relay is for members.", http.StatusForbidden)
		return
	}
	tok, err := s.Minter.Mint(v.Subject, session.IDHash(id), time.Now())
	if err != nil {
		http.Error(w, "Could not make a token.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_in": int(relay.Lifetime.Seconds())})
}

// viewer combines the Clubroom's claims (identity, status, 42 link) with this platform's
// own grants (decision: roles are split). A banned user has no viewer.
func (s *Server) viewer(r *http.Request) (Viewer, bool) {
	_, d := s.Sessions.Get(r)
	return s.fromData(d)
}

// Who is what the proxy asks: the signed-in user's subject.
func (s *Server) Who(r *http.Request) (string, bool) {
	v, ok := s.viewer(r)
	return v.Subject, ok
}

// isMaintainer says whether the account signing in is a maintainer: its "login" claim is in
// AdminLogins and its 42 account is linked (ft_linked true). Decided 2026-11-27: a
// maintainer links their 42 account first, and "login" is then taken as the 42 login.
// Without the link, the login claim alone could match a maintainer's name.
func (s *Server) isMaintainer(claims map[string]any) bool {
	login, _ := claims["login"].(string)
	if login == "" || !truthy(claims["ft_linked"]) {
		return false
	}
	for _, a := range s.AdminLogins {
		if strings.EqualFold(a, login) {
			return true
		}
	}
	return false
}

// securityTxt publishes the abuse contact (RFC 9116), as the threat model asks before the
// relay opens to members.
// securityTxt answers /.well-known/security.txt (RFC 9116). Expires is fixed when the routes
// are built, 180 days ahead: under the year the RFC allows, and it does not move with every
// request. A server that runs past it publishes a stale date, which is what the field is for.
func (s *Server) securityTxt(expires time.Time) http.HandlerFunc {
	body := fmt.Sprintf("Contact: %s\nExpires: %s\nPreferred-Languages: en, pt\n",
		s.AbuseContact, expires.UTC().Format(time.RFC3339))
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, body)
	}
}

// staticHeaders gives the OS's files, for local tests, the enforced Content-Security-Policy
// of the OS's own Caddyfile (deploy/Caddyfile in the OS repository), and no caching on every
// file (the Caddyfile does that only for the page and boot files) so a rebuild shows at once.
func staticHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// plainDir serves files only: no file or folder whose name starts with a dot, and no listing
// of a folder that has no index.html.
type plainDir struct{ d http.Dir }

func (p plainDir) Open(name string) (http.File, error) {
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			return nil, os.ErrNotExist
		}
	}
	f, err := p.d.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.IsDir() {
		idx, err := p.d.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			f.Close()
			return nil, os.ErrNotExist
		}
		idx.Close()
	}
	return f, nil
}
