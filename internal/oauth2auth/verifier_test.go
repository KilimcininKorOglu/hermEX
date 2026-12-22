package oauth2auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
)

type memStore struct {
	mu           sync.Mutex
	keys         map[string]directory.OAuthSigningKey
	providers    []directory.OAuthProvider
	allowBuiltin bool
	clients      map[string]directory.OAuthClient
	codes        map[string]directory.OAuthAuthCode
	grants       map[int64]directory.OAuthGrant
	nextGrantID  int64
	users        map[int64]string
}

func newMemStore() *memStore {
	return &memStore{
		keys:         make(map[string]directory.OAuthSigningKey),
		allowBuiltin: true,
		clients:      make(map[string]directory.OAuthClient),
		codes:        make(map[string]directory.OAuthAuthCode),
		grants:       make(map[int64]directory.OAuthGrant),
		users:        map[int64]string{1: "alice@example.test"},
	}
}

func (m *memStore) ListOAuthSigningKeys() ([]directory.OAuthSigningKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []directory.OAuthSigningKey
	for _, k := range m.keys {
		out = append(out, k)
	}
	return out, nil
}

func (m *memStore) SaveOAuthSigningKey(k directory.OAuthSigningKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[k.KID] = k
	return nil
}

func (m *memStore) ProvidersForUserDomain(_ string) ([]directory.OAuthProvider, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]directory.OAuthProvider(nil), m.providers...), m.allowBuiltin, nil
}

func (m *memStore) IsOAuthJTIActive(jti string, now int64) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, g := range m.grants {
		if g.TokenJTI == jti && !g.Revoked && g.ExpiresAt > now {
			return id, true, nil
		}
	}
	return 0, false, nil
}

func (m *memStore) TouchOAuthGrant(grantID, now int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.grants[grantID]; ok {
		g.LastUsedAt = now
		m.grants[grantID] = g
	}
}

func (m *memStore) GetOAuthClientByClientID(clientID string) (directory.OAuthClient, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	return c, ok, nil
}

func (m *memStore) StoreOAuthAuthCode(c directory.OAuthAuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[c.CodeHash] = c
	return nil
}

func (m *memStore) ConsumeOAuthAuthCode(codeHash string, now int64) (directory.OAuthAuthCode, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.codes[codeHash]
	if !ok || c.Used || c.ExpiresAt <= now {
		return directory.OAuthAuthCode{}, false, nil
	}
	c.Used = true
	m.codes[codeHash] = c
	return c, true, nil
}

func (m *memStore) CreateOAuthGrant(g directory.OAuthGrant) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextGrantID++
	g.ID = m.nextGrantID
	m.grants[g.ID] = g
	return g.ID, nil
}

func (m *memStore) RotateOAuthGrant(oldHash, newHash, newJTI string, newExpiresAt, now int64) (directory.OAuthGrant, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, g := range m.grants {
		if g.RefreshTokenHash == oldHash {
			if g.Revoked || g.ExpiresAt <= now {
				return directory.OAuthGrant{}, false, nil
			}
			g.RefreshTokenHash, g.TokenJTI, g.ExpiresAt, g.LastUsedAt = newHash, newJTI, newExpiresAt, now
			m.grants[id] = g
			g.UserEmail = m.users[g.UserID]
			return g, true, nil
		}
	}
	return directory.OAuthGrant{}, false, nil
}

func (m *memStore) RevokeOAuthGrantByToken(hashOrJTI string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, g := range m.grants {
		if (g.RefreshTokenHash == hashOrJTI || g.TokenJTI == hashOrJTI) && !g.Revoked {
			g.Revoked = true
			g.RefreshTokenHash = ""
			m.grants[id] = g
			return true, nil
		}
	}
	return false, nil
}

func (m *memStore) UserEmailByID(userID int64) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.users[userID]
	return e, ok, nil
}

func TestExternalJWKSAndSecurityRejections(t *testing.T) {
	extPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := JWK{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: "ext-k1",
		N: base64.RawURLEncoding.EncodeToString(extPriv.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]string{
			"issuer":   srvURL,
			"jwks_uri": srvURL + "/jwks",
		}); err != nil {
			t.Fatal(err)
		}
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(map[string]any{"keys": []JWK{pubJWK}}); err != nil {
			t.Fatal(err)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	srvURL = ts.URL

	st := newMemStore()
	st.allowBuiltin = false
	st.providers = []directory.OAuthProvider{{
		ID: 1, Name: "ExtOIDC", ProviderType: "oidc", Issuer: srvURL,
		Audience: "hermex-mail", UsernameClaim: "email", Enabled: true,
	}}
	v := NewVerifier(st, "mail.example.test", nil)
	v.AllowInternalForTests()

	signExt := func(key *rsa.PrivateKey, iss, aud, scope string, exp time.Time) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iss": iss, "aud": aud, "email": "alice@example.test", "scope": scope, "exp": exp.Unix(),
		})
		tok.Header["kid"] = "ext-k1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	good := signExt(extPriv, srvURL, "hermex-mail", "openid email imap", time.Now().Add(time.Hour))
	p, err := v.VerifyBearer(context.Background(), "alice@example.test", "imap", good)
	if err != nil || p.Email != "alice@example.test" {
		t.Fatalf("VerifyBearer(good) = %+v, %v", p, err)
	}
	// Wrong key, expired, wrong audience, wrong issuer, wrong scope, alg=none must all fail
	for name, badTok := range map[string]string{
		"wrong key": signExt(otherPriv, srvURL, "hermex-mail", "imap", time.Now().Add(time.Hour)),
		"expired":   signExt(extPriv, srvURL, "hermex-mail", "imap", time.Now().Add(-5*time.Minute)),
		"wrong aud": signExt(extPriv, srvURL, "other-app", "imap", time.Now().Add(time.Hour)),
		"wrong iss": signExt(extPriv, "https://evil.test", "hermex-mail", "imap", time.Now().Add(time.Hour)),
		"bad scope": signExt(extPriv, srvURL, "hermex-mail", "calendar.only", time.Now().Add(time.Hour)),
		"alg none":  base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+srvURL+`","email":"alice@example.test","exp":9999999999}`)) + ".",
	} {
		if _, err := v.VerifyBearer(context.Background(), "alice@example.test", "imap", badTok); err == nil {
			t.Errorf("%s token unexpectedly accepted", name)
		}
	}
}

func TestExternalIntrospectionFallback(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		reply := map[string]any{"active": false}
		if r.FormValue("token") == "opaque-ok" {
			reply = map[string]any{
				"active": true, "email": "alice@example.test", "scope": "smtp", "exp": time.Now().Add(time.Hour).Unix(),
			}
		}
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			t.Fatal(err)
		}
	}))
	defer ts.Close()

	st := newMemStore()
	st.allowBuiltin = false
	st.providers = []directory.OAuthProvider{{
		ID: 2, Name: "OpaqueIdP", ProviderType: "oauth2", Issuer: ts.URL,
		IntrospectionEndpoint: ts.URL, ClientID: "mail", ClientSecret: "sec", Enabled: true,
	}}
	v := NewVerifier(st, "mail.example.test", nil)
	v.AllowInternalForTests()

	p, err := v.VerifyBearer(context.Background(), "alice@example.test", "smtp", "opaque-ok")
	if err != nil || p.Email != "alice@example.test" {
		t.Fatalf("VerifyBearer(opaque-ok) = %+v, %v", p, err)
	}
	if _, err := v.VerifyBearer(context.Background(), "alice@example.test", "smtp", "opaque-revoked"); err == nil {
		t.Fatal("revoked opaque token accepted")
	}
}

func makePKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func mustValidateAuthorize(t *testing.T, srv *Server, clientID, redir, challenge string) AuthorizeRequest {
	t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redir},
		"scope":                 {"openid email offline_access imap smtp"},
		"state":                 {"st1"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	req, err := srv.ValidateAuthorize(q)
	if err != nil {
		t.Fatalf("ValidateAuthorize: %v", err)
	}
	return req
}

func TestUserMCPScopeIsolationAndVerifyBearerForMCP(t *testing.T) {
	if hasRequiredScope([]string{"mail"}, "mcp:mail.read") {
		t.Fatal("mail scope must not satisfy mcp:mail.read")
	}
	if hasRequiredScope([]string{"full_access"}, "mcp:mail.send") {
		t.Fatal("full_access scope must not satisfy mcp:mail.send")
	}
	if !hasRequiredScope([]string{"mcp:mail.read"}, "mcp:mail.read") {
		t.Fatal("exact mcp:mail.read scope must match")
	}
	if !hasRequiredScope([]string{"mcp:mail.read"}, "MCP:MAIL.READ") {
		t.Fatal("case-insensitive exact mcp scope must match")
	}
	assertMCPAuthorizeAndVerify(t)
}

func assertMCPAuthorizeAndVerify(t *testing.T) {
	t.Helper()
	st := newMemStore()
	st.clients["ai-client"] = directory.OAuthClient{
		ClientID:     "ai-client",
		Name:         "AI Assistant",
		RedirectURIs: "http://localhost/cb",
		Scopes:       "mail mcp:mail.read",
		IsPublic:     true,
		Enabled:      true,
	}
	v := NewVerifier(st, "mail.example.test", nil)
	srv := NewServer(st, v)

	ch := makePKCEChallenge("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH")
	badQ := url.Values{
		"response_type":         {"code"},
		"client_id":             {"ai-client"},
		"redirect_uri":          {"http://localhost/cb"},
		"scope":                 {"mcp:mail.send"},
		"code_challenge":        {ch},
		"code_challenge_method": {"S256"},
	}
	if _, err := srv.ValidateAuthorize(badQ); err == nil || err.Error() != "invalid_scope" {
		t.Fatalf("expected invalid_scope for disallowed mcp:mail.send, got %v", err)
	}

	mailTok := mintTestOAuthToken(t, srv, st.clients["ai-client"], []string{"mail"}, ch)
	if _, err := v.VerifyBearerForMCP(context.Background(), mailTok.AccessToken); err == nil {
		t.Fatal("VerifyBearerForMCP accepted mail-only token without mcp:* scope")
	}

	mcpTok := mintTestOAuthToken(t, srv, st.clients["ai-client"], []string{"mcp:mail.read"}, ch)
	p, err := v.VerifyBearerForMCP(context.Background(), mcpTok.AccessToken)
	if err != nil || p.Email != "alice@example.test" {
		t.Fatalf("VerifyBearerForMCP(mcp:mail.read) = %+v, %v", p, err)
	}
}

func mintTestOAuthToken(t *testing.T, srv *Server, client directory.OAuthClient, scopes []string, ch string) TokenResponse {
	t.Helper()
	code, err := srv.IssueAuthorizationCode(1, AuthorizeRequest{
		Client: client, RedirectURI: "http://localhost/cb", Scopes: scopes,
		CodeChallenge: ch, CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := srv.ExchangeCode(client.ClientID, "", code, "http://localhost/cb", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
