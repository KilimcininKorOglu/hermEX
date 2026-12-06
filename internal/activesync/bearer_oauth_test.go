package activesync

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

type oauthEASAuth struct {
	mbox   string
	priv   bool
	tokens map[string]string
}

func (a *oauthEASAuth) Authenticate(_, _ string) (string, bool) { return "", false }

func (a *oauthEASAuth) Privileges(user string) (directory.ServicePrivileges, bool) {
	if strings.EqualFold(user, "alice@oauth.test") {
		return directory.ServicePrivileges{EAS: a.priv}, true
	}
	return directory.ServicePrivileges{}, false
}

func (a *oauthEASAuth) OAuthAvailable() bool { return true }

func (a *oauthEASAuth) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (a *oauthEASAuth) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "eas" {
		return "", "", false
	}
	email, ok := a.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	return a.mbox, email, true
}

func TestActiveSyncBearerAuthAndChallenges(t *testing.T) {
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	auth := &oauthEASAuth{mbox: mbox, priv: true, tokens: map[string]string{"eas-tok": "alice@oauth.test"}}
	srv := NewServer(auth, directory.StaticAccounts{"alice@oauth.test": {MailboxPath: mbox}}, "mail.oauth.test")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "/Microsoft-Server-ActiveSync", nil))
	wa := rec.Header().Values("WWW-Authenticate")
	if rec.Code != http.StatusUnauthorized || len(wa) != 2 || !strings.HasPrefix(wa[1], "Bearer") {
		t.Fatalf("unauthed ActiveSync = %d wa=%v", rec.Code, wa)
	}

	req := httptest.NewRequest(http.MethodOptions, "/Microsoft-Server-ActiveSync", nil)
	req.Header.Set("Authorization", "Bearer eas-tok")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || rec2.Header().Get("MS-ASProtocolVersions") == "" {
		t.Fatalf("Bearer ActiveSync OPTIONS = %d headers=%v", rec2.Code, rec2.Header())
	}

	auth.priv = false
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, req)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("disabled EAS privilege = %d, want 403", rec3.Code)
	}
}
