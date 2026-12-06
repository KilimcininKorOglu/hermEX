package ews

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

type oauthEWSAuth struct {
	mbox   string
	tokens map[string]string
}

func (a *oauthEWSAuth) Authenticate(_, _ string) (string, bool) { return "", false }

func (a *oauthEWSAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if strings.EqualFold(user, "alice@oauth.test") {
		return directory.ServicePrivileges{POP3IMAP: true, SMTP: true, Web: true, EAS: true, DAV: true}, true
	}
	return directory.ServicePrivileges{}, false
}

func (a *oauthEWSAuth) OAuthAvailable() bool { return true }

func (a *oauthEWSAuth) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (a *oauthEWSAuth) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "ews" {
		return "", "", false
	}
	email, ok := a.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	return a.mbox, email, true
}

func TestEWSBearerAuthAndChallenges(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	auth := &oauthEWSAuth{mbox: mbox, tokens: map[string]string{"ews-tok": "alice@oauth.test"}}
	srv := NewServer(auth, directory.StaticAccounts{"alice@oauth.test": {MailboxPath: mbox}}, "mail.oauth.test")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/EWS/Exchange.asmx", nil))
	wa := rec.Header().Values("WWW-Authenticate")
	if rec.Code != http.StatusUnauthorized || len(wa) != 2 || !strings.HasPrefix(wa[1], "Bearer") {
		t.Fatalf("unauthed EWS = %d wa=%v", rec.Code, wa)
	}

	req := httptest.NewRequest(http.MethodGet, "/EWS/Exchange.asmx", nil)
	req.Header.Set("Authorization", "Bearer ews-tok")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req)
	// GET is past auth (405 Method Not Allowed instead of 401)
	if rec2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Bearer EWS status = %d, want 405", rec2.Code)
	}
}
