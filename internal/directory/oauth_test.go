package directory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stubOAuthVerifier struct {
	principal OAuthPrincipal
	err       error
}

func (s stubOAuthVerifier) VerifyBearer(_ context.Context, _, _, _ string) (OAuthPrincipal, error) {
	return s.principal, s.err
}

func TestExtractBearerTokenAndChallenges(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "bearer tok.123")
	tok, ok := ExtractBearerToken(req)
	if !ok || tok != "tok.123" {
		t.Fatalf("ExtractBearerToken = %q, %v", tok, ok)
	}
	req.Header.Set("Authorization", "Basic dXNlcjpw")
	if _, ok := ExtractBearerToken(req); ok {
		t.Fatal("Basic accepted as Bearer")
	}
	req.Header.Set("Authorization", "Bearer   ")
	if _, ok := ExtractBearerToken(req); ok {
		t.Fatal("empty Bearer accepted")
	}

	rec := httptest.NewRecorder()
	SetHTTPUnauthorizedChallenges(rec, "hermEX", true)
	vals := rec.Header().Values("WWW-Authenticate")
	if len(vals) != 2 || !strings.HasPrefix(vals[0], "Basic") || !strings.HasPrefix(vals[1], "Bearer") {
		t.Fatalf("WWW-Authenticate = %v", vals)
	}
}

func TestOAuthDirectoryCRUDAndAuth(t *testing.T) {
	d, domID, userID := setupOAuthDirectoryFixture(t)
	pid := mustCreateTestOAuthProvider(t, d)
	bid := mustBindTestOAuthDomain(t, d, domID, pid)
	gid := mustCreateTestOAuthGrant(t, d, userID)

	d.SetOAuthVerifier(stubOAuthVerifier{principal: OAuthPrincipal{Email: "alice@oauth.test", JTI: "jti-1", GrantID: gid, Issuer: "https://idp.oauth.test/realms/mail"}})
	if !d.OAuthAvailable() {
		t.Fatal("OAuthAvailable = false, want true")
	}
	if _, canon, ok := d.AuthenticateBearer(context.Background(), "alice@oauth.test", "mail", "tok"); !ok || canon != "alice@oauth.test" {
		t.Fatalf("AuthenticateBearer failed: ok=%v canon=%q", ok, canon)
	}
	assertOAuthDomainPolicies(t, d, domID, pid, bid, gid)
	assertOAuthCrossUserAndCleanup(t, d, bid, pid, gid)
}

func setupOAuthDirectoryFixture(t *testing.T) (*SQLDirectory, int64, int64) {
	t.Helper()
	d := freshSQL(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	root := t.TempDir()
	seedDomain(t, d, root, "oauth.test")
	seedUser(t, d, root, "alice@oauth.test", "StrongPass1!")
	doms, err := d.ListDomains()
	if err != nil || len(doms) == 0 {
		t.Fatalf("ListDomains = %v, %v", doms, err)
	}
	userID, okUID, err := d.UserID("alice@oauth.test")
	if err != nil || !okUID {
		t.Fatalf("UserID = %d, %v, %v", userID, okUID, err)
	}
	return d, doms[0].ID, userID
}

func mustCreateTestOAuthProvider(t *testing.T, d *SQLDirectory) int64 {
	t.Helper()
	pid, err := d.CreateOAuthProvider(OAuthProvider{
		Name: "KeycloakTest", ProviderType: "oidc", Issuer: "https://idp.oauth.test/realms/mail",
		ClientID: "hermex", ClientSecret: "super-secret", Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateOAuthProvider: %v", err)
	}
	gotP, found, err := d.GetOAuthProvider(pid)
	if err != nil || !found || gotP.ClientSecret != "super-secret" {
		t.Fatalf("GetOAuthProvider = %+v, %v, %v", gotP, found, err)
	}
	if _, err := d.CreateOAuthProvider(OAuthProvider{Name: "BadHTTP", Issuer: "http://evil.example/idp", Enabled: true}); err == nil {
		t.Fatal("insecure http issuer accepted")
	}
	return pid
}

func mustBindTestOAuthDomain(t *testing.T, d *SQLDirectory, domID, pid int64) int64 {
	t.Helper()
	bid, err := d.BindOAuthDomain(OAuthDomainBinding{
		DomainID: domID, ProviderID: pid, UseBuiltin: true, RequireOAuth: true, Enabled: true,
	})
	if err != nil {
		t.Fatalf("BindOAuthDomain: %v", err)
	}
	if _, ok := d.AuthenticateProtocol("alice@oauth.test", "StrongPass1!"); ok {
		t.Fatal("AuthenticateProtocol allowed password while require_oauth=true")
	}
	if ok, err := d.UpdateOAuthDomainBinding(OAuthDomainBinding{
		ID: bid, DomainID: domID, ProviderID: pid, UseBuiltin: true, RequireOAuth: false, Enabled: true,
	}); err != nil || !ok {
		t.Fatalf("UpdateOAuthDomainBinding: %v %v", ok, err)
	}
	if _, ok := d.AuthenticateProtocol("alice@oauth.test", "StrongPass1!"); !ok {
		t.Fatal("AuthenticateProtocol refused password after require_oauth disabled")
	}
	return bid
}

func mustCreateTestOAuthGrant(t *testing.T, d *SQLDirectory, userID int64) int64 {
	t.Helper()
	cid, err := d.CreateOAuthClient(OAuthClient{
		ClientID: "thunderbird-test", Name: "Thunderbird Test", RedirectURIs: "http://localhost/cb", IsPublic: true, Enabled: true,
	})
	if err != nil || cid <= 0 {
		t.Fatalf("CreateOAuthClient: %v", err)
	}
	now := time.Now().Unix()
	gid, err := d.CreateOAuthGrant(OAuthGrant{
		UserID: userID, ClientID: "thunderbird-test", ClientName: "Thunderbird Test",
		Scopes: "openid email mail", RefreshTokenHash: "rhash1", TokenJTI: "jti-1",
		ExpiresAt: now + 3600, CreatedAt: now,
	})
	if err != nil || gid <= 0 {
		t.Fatalf("CreateOAuthGrant: %v", err)
	}
	return gid
}

func assertOAuthDomainPolicies(t *testing.T, d *SQLDirectory, domID, pid, bid, gid int64) {
	t.Helper()
	if ok, err := d.UpdateOAuthDomainBinding(OAuthDomainBinding{
		ID: bid, DomainID: domID, ProviderID: pid, UseBuiltin: false, RequireOAuth: false, Enabled: true,
	}); err != nil || !ok {
		t.Fatalf("UpdateOAuthDomainBinding: %v %v", ok, err)
	}
	if _, _, ok := d.AuthenticateBearer(context.Background(), "", "mail", "tok"); ok {
		t.Fatal("AuthenticateBearer accepted built-in token when use_builtin=false")
	}
	d.SetOAuthVerifier(stubOAuthVerifier{principal: OAuthPrincipal{Email: "alice@oauth.test", Issuer: "https://idp.oauth.test/realms/mail"}})
	if _, canon, ok := d.AuthenticateBearer(context.Background(), "", "mail", "tok"); !ok || canon != "alice@oauth.test" {
		t.Fatalf("AuthenticateBearer external bound issuer failed: ok=%v canon=%q", ok, canon)
	}
	d.SetOAuthVerifier(stubOAuthVerifier{principal: OAuthPrincipal{Email: "alice@oauth.test", Issuer: "https://rogue.idp.test"}})
	if _, _, ok := d.AuthenticateBearer(context.Background(), "", "mail", "tok"); ok {
		t.Fatal("AuthenticateBearer allowed mismatched external issuer")
	}
	d.SetOAuthVerifier(stubOAuthVerifier{principal: OAuthPrincipal{Email: "alice@oauth.test", JTI: "jti-1", GrantID: gid}})
	if ok, err := d.UpdateOAuthDomainBinding(OAuthDomainBinding{
		ID: bid, DomainID: domID, ProviderID: pid, UseBuiltin: true, RequireOAuth: false, Enabled: true,
	}); err != nil || !ok {
		t.Fatalf("UpdateOAuthDomainBinding restore: %v %v", ok, err)
	}
}

func assertOAuthCrossUserAndCleanup(t *testing.T, d *SQLDirectory, bid, pid, gid int64) {
	t.Helper()
	assertOAuthGrantRevocation(t, d, gid)
	d.SetOAuthVerifier(stubOAuthVerifier{err: errors.New("expired")})
	if _, _, ok := d.AuthenticateBearer(context.Background(), "alice@oauth.test", "mail", "tok"); ok {
		t.Fatal("AuthenticateBearer succeeded on verifier error")
	}
	if del, err := d.DeleteOAuthDomainBinding(bid); err != nil || !del {
		t.Fatalf("DeleteOAuthDomainBinding: %v %v", del, err)
	}
	if del, err := d.DeleteOAuthProvider(pid); err != nil || !del {
		t.Fatalf("DeleteOAuthProvider: %v %v", del, err)
	}
}

func assertOAuthGrantRevocation(t *testing.T, d *SQLDirectory, gid int64) {
	t.Helper()
	if _, _, ok := d.AuthenticateBearer(context.Background(), "bob@oauth.test", "mail", "tok"); ok {
		t.Fatal("AuthenticateBearer allowed cross-user presentation")
	}
	if rev, err := d.RevokeOAuthGrantByID("bob@oauth.test", gid); err != nil || rev {
		t.Fatalf("cross-user RevokeOAuthGrantByID = %v, %v", rev, err)
	}
	if rev, err := d.RevokeOAuthGrantByID("alice@oauth.test", gid); err != nil || !rev {
		t.Fatalf("owner RevokeOAuthGrantByID = %v, %v", rev, err)
	}
	if _, active, err := d.IsOAuthJTIActive("jti-1", time.Now().Unix()); err != nil || active {
		t.Fatalf("revoked JTI still active: active=%v err=%v", active, err)
	}
}
