package jmap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type oauthJMAPAuth struct {
	*jmapFakeDir
	tokens map[string]string
}

func (a *oauthJMAPAuth) OAuthAvailable() bool { return true }

func (a *oauthJMAPAuth) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (a *oauthJMAPAuth) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "jmap" {
		return "", "", false
	}
	email, ok := a.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	a.mu.Lock()
	u, exists := a.users[email]
	a.mu.Unlock()
	if !exists {
		return "", "", false
	}
	return u.mbox, email, true
}

func TestJMAPBearerAuthSessionAndChallenges(t *testing.T) {
	baseDir, _, _ := newFakeJMAPDir(t)
	auth := &oauthJMAPAuth{
		jmapFakeDir: baseDir,
		tokens:      map[string]string{"jmap-tok": "alice@test.example"},
	}
	srv := NewServer(auth, auth, auth, "mail.test.example")
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/jmap/session", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthed /jmap/session status = %d, want 401", rec.Code)
	}
	wa := rec.Header().Values("WWW-Authenticate")
	if len(wa) != 2 || !strings.HasPrefix(wa[0], "Basic") || !strings.HasPrefix(wa[1], "Bearer") {
		t.Fatalf("WWW-Authenticate = %v, want Basic + Bearer", wa)
	}

	req := httptest.NewRequest(http.MethodGet, "/jmap/session", nil)
	req.Header.Set("Authorization", "Bearer jmap-tok")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "alice@test.example") {
		t.Fatalf("Bearer /jmap/session = %d body=%s", rec2.Code, rec2.Body.String())
	}
}
