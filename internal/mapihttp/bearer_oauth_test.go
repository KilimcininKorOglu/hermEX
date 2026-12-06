package mapihttp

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

type oauthMAPIAuth struct {
	mbox   string
	tokens map[string]string
}

func (a *oauthMAPIAuth) Authenticate(_, _ string) (string, bool) { return "", false }

func (a *oauthMAPIAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if strings.EqualFold(user, "alice@oauth.test") {
		return directory.ServicePrivileges{POP3IMAP: true, SMTP: true, Web: true, EAS: true, DAV: true}, true
	}
	return directory.ServicePrivileges{}, false
}

func (a *oauthMAPIAuth) OAuthAvailable() bool { return true }

func (a *oauthMAPIAuth) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (a *oauthMAPIAuth) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "mapi" {
		return "", "", false
	}
	email, ok := a.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	return a.mbox, email, true
}

func TestMAPIHTTPBearerAuthAndChallenges(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	auth := &oauthMAPIAuth{mbox: mbox, tokens: map[string]string{"mapi-tok": "alice@oauth.test"}}
	srv := NewServer(auth, directory.StaticAccounts{"alice@oauth.test": {MailboxPath: mbox}}, "mail.oauth.test", nil)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mapi/emsmdb/", nil))
	wa := rec.Header().Values("WWW-Authenticate")
	if rec.Code != http.StatusUnauthorized || len(wa) != 2 || !strings.HasPrefix(wa[1], "Bearer") {
		t.Fatalf("unauthed MAPI = %d wa=%v", rec.Code, wa)
	}

	// Valid Bearer passes authentication into EMSMDB handler (GET -> 405, proving auth passed!)
	req := httptest.NewRequest(http.MethodGet, "/mapi/emsmdb/", nil)
	req.Header.Set("Authorization", "Bearer mapi-tok")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Bearer MAPI status = %d, want 405", rec2.Code)
	}
}
