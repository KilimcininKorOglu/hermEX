package dav

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type oauthDAVAuth struct {
	mbox   string
	priv   bool
	tokens map[string]string
}

func (a *oauthDAVAuth) Authenticate(_, _ string) (string, bool) { return "", false }

func (a *oauthDAVAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if !strings.EqualFold(user, "alice@oauth.test") {
		return directory.ServicePrivileges{}, false
	}
	return directory.ServicePrivileges{DAV: a.priv}, true
}

func (a *oauthDAVAuth) OAuthAvailable() bool { return true }

func (a *oauthDAVAuth) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (a *oauthDAVAuth) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "dav" {
		return "", "", false
	}
	email, ok := a.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	return a.mbox, email, true
}

func TestDAVBearerAuthAndChallenges(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	auth := &oauthDAVAuth{mbox: mbox, priv: true, tokens: map[string]string{"dav-tok": "alice@oauth.test"}}
	srv := NewServer(auth, directory.StaticAccounts{"alice@oauth.test": {MailboxPath: mbox}}, "mail.oauth.test")
	h := srv.Handler()

	// Unauthenticated emits both Basic (first) and Bearer WWW-Authenticate challenges
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "/dav/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	wa := rec.Header().Values("WWW-Authenticate")
	if len(wa) != 2 || !strings.HasPrefix(wa[0], "Basic") || !strings.HasPrefix(wa[1], "Bearer") {
		t.Fatalf("WWW-Authenticate = %v, want Basic + Bearer", wa)
	}

	// Valid Bearer authenticates PROPFIND /dav/
	req := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req.Header.Set("Authorization", "Bearer dav-tok")
	req.Header.Set("Depth", "0")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusMultiStatus {
		t.Fatalf("Bearer PROPFIND status = %d, want 207 (%s)", rec2.Code, rec2.Body.String())
	}

	// Privilege enforcement (DAV=false -> 403)
	auth.priv = false
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("disabled DAV privilege status = %d, want 403", rec3.Code)
	}
}
