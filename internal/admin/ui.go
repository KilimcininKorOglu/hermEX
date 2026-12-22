package admin

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/serve"
)

// uiClaims returns the session claims for a UI request, or ok=false when the
// caller should redirect to the login page.
func (s *Server) uiClaims(r *http.Request) (claims, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return claims{}, false
	}
	cl, err := verifyToken(s.secret, c.Value)
	if err != nil {
		return claims{}, false
	}
	// A pending session has cleared the password only. Reading it as no session
	// at all here gates every panel page at once, rather than leaving each page
	// to remember a check of its own.
	if cl.Pending {
		return claims{}, false
	}
	if !s.sessionActive(cl) {
		return claims{}, false
	}
	// The panel pages sit outside protect(), so they report the operator here.
	serve.SetUser(r, cl.Login)
	return cl, true
}

// uiRequireSystemPage gates a UI read page on a session and read authority: no
// session redirects to login; a caller without system read access gets 403. A
// read-only system administrator is admitted, pages only read, while write
// actions on those pages are gated separately by uiAuthorized. ok=false means a
// response was already written.
func (s *Server) uiRequireSystemPage(w http.ResponseWriter, r *http.Request) bool {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return false
	}
	if !s.isSystemReadAdmin(cl.UserID) {
		http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
		return false
	}
	return true
}

// render writes an HTML template response in the language requestLang picks
// for r.
//
// The template is executed into a buffer first. Executing straight into the
// response writer commits the 200 and part of the body before a failure partway
// through can be noticed, so the error branch could only append an error to a page
// already on the wire: the operator got a silently truncated page under a stale
// 200, which for a management UI is the worst outcome, since a half-rendered form
// misrepresents state. Buffering costs one page of memory and makes the failure a
// clean 500 carrying none of the partial render.
func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	var buf bytes.Buffer
	if err := tmpls[requestLang(r)].ExecuteTemplate(&buf, name, data); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelError, Subsystem: logging.Admin, Name: "render.fail",
			Fields: logging.Fields{"template": name}, Err: err.Error(),
		})
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := buf.WriteTo(w); err != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "render.write.fail",
			Fields: logging.Fields{"template": name}, Err: err.Error(),
		})
	}
}

// noStoreAdmin marks every admin response no-store, so operator HTML (domains,
// users, DKIM keys, the mail queue) never lands in a browser's disk cache or
// back/forward cache, where a later user of a shared machine could read it. It
// exempts /admin/static/, whose files carry no operator data and keep their own
// cacheable policy.
func noStoreAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/admin/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// staticAsset is one embedded file served under /admin/static/, with a content
// hash computed once at startup so a conditional request can be answered without
// re-hashing.
type staticAsset struct {
	data    []byte
	etag    string
	version string // the hash prefix a versioned URL carries
}

// buildStaticAssets hashes every embedded static file once, keyed by its base
// name, so staticHandler can serve a strong ETag without touching disk per
// request.
func buildStaticAssets() map[string]staticAsset {
	assets := make(map[string]staticAsset)
	entries, err := fs.ReadDir(staticFS, "static")
	if err != nil {
		return assets
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, err := staticFS.ReadFile("static/" + e.Name())
		if err != nil {
			continue
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		assets[e.Name()] = staticAsset{data: data, etag: `"` + sum + `"`, version: sum[:assetVersionLen]}
	}
	return assets
}

// Cache-Control values for the two ways a static asset is requested. A URL that
// carries the current content version names bytes that never change, so it is
// cached for a year without revalidation. Any other URL, unversioned or carrying
// an old version, names whatever the file holds now, so it keeps a short max-age:
// caching it as immutable would pin the current bytes under an old version.
const (
	staticVersionedCache   = "public, max-age=31536000, immutable"
	staticUnversionedCache = "public, max-age=3600"
)

// staticHandler serves the embedded static assets under /admin/static/. Pages
// link them through assetURL, whose version query makes the versioned URL
// immutable. Every response also carries a strong ETag, so http.ServeContent
// answers a matching If-None-Match with 304 and handles Range and HEAD. A zero
// modTime makes it rely on the ETag alone, never a restart-varying Last-Modified.
func staticHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/admin/static/")
		a, ok := staticAssets[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		cache := staticUnversionedCache
		if r.URL.Query().Get("v") == a.version {
			cache = staticVersionedCache
		}
		w.Header().Set("Cache-Control", cache)
		w.Header().Set("ETag", a.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.data))
	})
}

// handleUILoginPage renders the login form, redirecting an already-signed-in
// admin to the dashboard.
func (s *Server) handleUILoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiClaims(r); ok {
		http.Redirect(w, r, "/admin/ui/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login.html", s.adminLoginPageData(r, ""))
}

// handleUILoginSubmit authenticates the login form and, on success, starts a
// session and redirects to the dashboard; on failure it re-renders the form.
func (s *Server) handleUILoginSubmit(w http.ResponseWriter, r *http.Request) {
	if s.isAdminPasswordDisabled(r) {
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "login.html", s.adminLoginPageData(r, "login.passwordDisabled"))
		return
	}
	login := r.PostFormValue("login")
	serve.SetUser(r, login)
	setAuditActorHint(r, login, 0)
	addr := serve.ClientAddr(r)
	if !s.limiter.Allowed(addr, login) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login.html", s.adminLoginPageData(r, "login.tooMany"))
		return
	}
	uid, _, ok, err := s.authAdmin(login, r.PostFormValue("password"))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		s.render(w, r, "login.html", s.adminLoginPageData(r, s.notice("login.serverError", err)))
		return
	}
	if !ok {
		s.recordAdminLogin(r, login, "password", directory.LoginOutcomeFailure)
		s.limiter.Fail(addr, login)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login.html", s.adminLoginPageData(r, "login.invalid"))
		return
	}
	s.completePasswordUILogin(w, r, addr, login, uid)
}

func (s *Server) completePasswordUILogin(w http.ResponseWriter, r *http.Request, addr, login string, uid int64) {
	s.limiter.Succeed(addr, login)
	caDec := directory.CheckConditionalAccess(s.dir, directory.ConditionalAccessInput{
		User: login, Protocol: "admin", AuthMethod: "password", ClientIP: addr, Stage: "password_precheck",
	})
	if !caDec.Allowed {
		s.recordAdminLogin(r, login, "password", directory.LoginOutcomeFailure)
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "login.html", s.adminLoginPageData(r, "ca.deniedLogin"))
		return
	}
	s.adoptSignInPrefs(r, login)
	required, err := s.secondFactorRequired(login)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		s.render(w, r, "login.html", s.adminLoginPageData(r, s.notice("login.serverError", err)))
		return
	}
	setAuditActorHint(r, login, uid)
	if required || caDec.RequireStepUp != "" {
		session, csrf := s.issuePendingSession(login, uid)
		setSessionCookies(w, session, csrf)
		s.recordLoginAudit(r, login, uid, "password", session, "auth.login_pending_2fa", directory.AuditOutcomeSuccess, map[string]any{"pending_2fa": true})
		http.Redirect(w, r, "/admin/ui/second-factor", http.StatusSeeOther)
		return
	}
	session, csrf := s.issueSession(login, uid)
	setSessionCookies(w, session, csrf)
	s.recordAdminLogin(r, login, "password", directory.LoginOutcomeSuccess)
	s.recordLoginAudit(r, login, uid, "password", session, "auth.login", directory.AuditOutcomeSuccess, nil)
	if !s.hasPanelAccess(uid) && s.hasJITEligibility(uid) {
		http.Redirect(w, r, "/admin/ui/jit", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/ui/", http.StatusSeeOther)
}

// handleUISecondFactorPage draws the code prompt for a pending panel login,
// sending anyone without one back to the sign-in form.
func (s *Server) handleUISecondFactorPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.pendingClaims(r); !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.renderCodeForm(w, r, http.StatusOK, "")
}

// handleUIDashboard renders the dashboard, redirecting to login without a
// session. The counts are scoped to what the caller may read: this page is the
// panel's first screen and the only one a domain-scoped admin reaches without a
// permission check, so unscoped totals would tell them how many mailboxes,
// domains and aliases every other tenant has.
func (s *Server) handleUIDashboard(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.hasPanelAccess(cl.UserID) && s.hasJITEligibility(cl.UserID) {
		http.Redirect(w, r, "/admin/ui/jit", http.StatusSeeOther)
		return
	}
	counts, err := s.dashboardCounts(cl.UserID)
	if err != nil {
		// A failed query must not read as an empty deployment: report it rather
		// than rendering three confident zeroes.
		s.render(w, r, "dashboard.html", map[string]any{
			"Nav": "dashboard", "Login": cl.Login, "CSRF": csrfCookieValue(r),
			"Error": s.notice("dashboard.readFailed", err),
		})

		return
	}
	s.render(w, r, "dashboard.html", map[string]any{
		"Nav":         "dashboard",
		"Login":       cl.Login,
		"CSRF":        csrfCookieValue(r),
		"UserCount":   counts.users,
		"DomainCount": counts.domains,
		"AliasCount":  counts.aliases,
	})

}

// dashboardCount holds the three headline numbers, already scoped.
type dashboardCount struct{ users, domains, aliases int }

// dashboardCounts totals the users, domains and aliases the caller may read. A
// system (or all-domains) admin counts everything; anyone else counts only their
// own domains. Aliases carry no domain id, so they are matched by the domain part
// of the alias address against the caller's domain names.
func (s *Server) dashboardCounts(userID int64) (dashboardCount, error) {
	users, err := s.dir.ListUsers()
	if err != nil {
		return dashboardCount{}, err
	}
	domains, err := s.dir.ListDomains()
	if err != nil {
		return dashboardCount{}, err
	}
	aliases, err := s.dir.ListAliases()
	if err != nil {
		return dashboardCount{}, err
	}
	all, ids := s.scopedReadDomains(userID)
	if all {
		return dashboardCount{users: len(users), domains: len(domains), aliases: len(aliases)}, nil
	}

	var out dashboardCount
	names := map[string]bool{}
	for _, d := range domains {
		if ids[d.ID] {
			out.domains++
			names[strings.ToLower(d.Name)] = true
		}
	}
	for _, u := range users {
		if ids[u.DomainID] {
			out.users++
		}
	}
	out.aliases = countAliasesIn(aliases, names)
	return out, nil
}

// countAliasesIn counts the aliases whose address belongs to one of the named
// domains. Aliases carry no domain id, so they are matched by the domain part of
// the alias address.
func countAliasesIn(aliases []directory.AliasInfo, names map[string]bool) int {
	n := 0
	for _, a := range aliases {
		at := strings.LastIndex(a.Alias, "@")
		if at >= 0 && names[strings.ToLower(a.Alias[at+1:])] {
			n++
		}
	}
	return n
}

// handleUILogout clears the session, a valid CSRF form token is required, and
// returns to the login page.
func (s *Server) handleUILogout(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !validFormCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	// Clearing the cookies only asks the browser to forget the token; anyone who
	// captured it keeps a working session until it expires. Revoke the row too.
	s.revokeSession(cl)
	ssoLogoutURL := s.resolveAdminSSOLogoutURL(r, cl.Jti)
	clearAdminSessionCookies(w)
	if ssoLogoutURL != "" {
		http.Redirect(w, r, ssoLogoutURL, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
}

// csrfCookieValue returns the request's CSRF token, or empty when absent.
func csrfCookieValue(r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil {
		return c.Value
	}
	return ""
}

// validFormCSRF reports whether the request's _csrf form field equals its CSRF
// cookie (compared in constant time), the form equivalent of the header
// double-submit the JSON API uses.
func validFormCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	return hmac.Equal([]byte(cookie.Value), []byte(r.PostFormValue("_csrf")))
}
