package oauth2auth

import (
	"context"
	"net/url"
	"testing"

	"hermex/internal/directory"
)

func TestBuiltinOAuth2PKCECodeRefreshAndRevoke(t *testing.T) {
	st, v, srv := setupTestBuiltinServer()
	verifier := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	req := mustValidateAuthorize(t, srv, "tb", "http://localhost:41234/callback", makePKCEChallenge(verifier))

	assertWrongPKCERefused(t, srv, req)
	toks := mustExchangeCodeForTokens(t, srv, req, verifier)
	assertVerifierAcceptsAndRefreshRotates(t, st, v, srv, toks)
}

func setupTestBuiltinServer() (*memStore, *Verifier, *Server) {
	st := newMemStore()
	st.clients["tb"] = directory.OAuthClient{
		ClientID:     "tb",
		Name:         "Thunderbird",
		RedirectURIs: "http://localhost/callback",
		Scopes:       "openid email profile offline_access imap smtp",
		IsPublic:     true,
		Enabled:      true,
	}
	v := NewVerifier(st, "mail.example.test", nil)
	return st, v, NewServer(st, v)
}

func assertWrongPKCERefused(t *testing.T, srv *Server, req AuthorizeRequest) {
	t.Helper()
	code, err := srv.IssueAuthorizationCode(1, req)
	if err != nil || code == "" {
		t.Fatalf("IssueAuthorizationCode: %v", err)
	}
	if _, err := srv.ExchangeCode("tb", "", code, req.RedirectURI, "wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyz"); err == nil {
		t.Fatal("wrong PKCE verifier accepted")
	}
}

func mustExchangeCodeForTokens(t *testing.T, srv *Server, req AuthorizeRequest, verifier string) TokenResponse {
	t.Helper()
	code, err := srv.IssueAuthorizationCode(1, req)
	if err != nil {
		t.Fatal(err)
	}
	toks, err := srv.ExchangeCode("tb", "", code, req.RedirectURI, verifier)
	if err != nil || toks.AccessToken == "" || toks.RefreshToken == "" || toks.IDToken == "" {
		t.Fatalf("ExchangeCode failed: %+v, err=%v", toks, err)
	}
	if _, err := srv.ExchangeCode("tb", "", code, req.RedirectURI, verifier); err == nil {
		t.Fatal("authorization code replay accepted")
	}
	return toks
}

func assertVerifierAcceptsAndRefreshRotates(t *testing.T, _ *memStore, v *Verifier, srv *Server, toks TokenResponse) {
	t.Helper()
	princ, err := v.VerifyBearer(context.Background(), "alice@example.test", "imap", toks.AccessToken)
	if err != nil || princ.Email != "alice@example.test" {
		t.Fatalf("VerifyBearer(builtin) = %+v, %v", princ, err)
	}
	rotated, err := srv.Refresh("tb", "", toks.RefreshToken)
	if err != nil || rotated.AccessToken == "" || rotated.RefreshToken == toks.RefreshToken {
		t.Fatalf("Refresh failed: %+v, err=%v", rotated, err)
	}
	if _, err := srv.Refresh("tb", "", toks.RefreshToken); err == nil {
		t.Fatal("reused refresh token accepted")
	}
	if err := srv.Revoke(rotated.AccessToken); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := v.VerifyBearer(context.Background(), "alice@example.test", "imap", rotated.AccessToken); err == nil {
		t.Fatal("revoked access token still verified")
	}
}

func TestValidateAuthorizeHostileInputs(t *testing.T) {
	st := newMemStore()
	st.clients["tb"] = directory.OAuthClient{
		ClientID: "tb", Name: "TB", RedirectURIs: "https://app.example.test/cb", IsPublic: true, Enabled: true,
	}
	v := NewVerifier(st, "mail.example.test", nil)
	srv := NewServer(st, v)

	bad := []url.Values{
		{"response_type": {"token"}, "client_id": {"tb"}, "redirect_uri": {"https://app.example.test/cb"}, "code_challenge": {"x"}, "code_challenge_method": {"S256"}},
		{"response_type": {"code"}, "client_id": {"tb"}, "redirect_uri": {"https://evil.attacker/cb"}, "code_challenge": {"x"}, "code_challenge_method": {"S256"}},
		{"response_type": {"code"}, "client_id": {"tb"}, "redirect_uri": {"https://app.example.test/cb"}},
		{"response_type": {"code"}, "client_id": {"tb"}, "redirect_uri": {"https://app.example.test/cb"}, "code_challenge": {"x"}, "code_challenge_method": {"plain"}},
	}
	for i, q := range bad {
		if _, err := srv.ValidateAuthorize(q); err == nil {
			t.Errorf("bad authorize request #%d unexpectedly succeeded", i)
		}
	}
}
