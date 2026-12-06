package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
)

type memSSOStore struct {
	mu       sync.Mutex
	states   map[string]directory.SSOAuthState
	replays  map[string]int64
	sessions map[string]directory.SSOSession
	sloHits  int64
}

func newMemSSOStore() *memSSOStore {
	return &memSSOStore{
		states:   make(map[string]directory.SSOAuthState),
		replays:  make(map[string]int64),
		sessions: make(map[string]directory.SSOSession),
	}
}

func (m *memSSOStore) CreateSSOAuthState(st directory.SSOAuthState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.states[st.StateHash] = st
	return nil
}

func (m *memSSOStore) ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (directory.SSOAuthState, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[stateHash]
	if !ok {
		return directory.SSOAuthState{}, false, nil
	}
	delete(m.states, stateHash)
	if st.ProviderID != providerID || st.Target != target || st.ExpiresAt < now {
		return directory.SSOAuthState{}, false, nil
	}
	return st, true, nil
}

func (m *memSSOStore) RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.replays[replayKey]; dup {
		return false, nil
	}
	m.replays[replayKey] = expiresAt
	return true, nil
}

func (m *memSSOStore) SaveSSOSession(sess directory.SSOSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sess.SessionJTI] = sess
	return nil
}

func (m *memSSOStore) GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionJTI]
	return s, ok, nil
}

func (m *memSSOStore) DeleteSSOSession(sessionJTI string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, sessionJTI)
	return nil
}

func (m *memSSOStore) TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for jti, s := range m.sessions {
		if s.ProviderID == providerID && s.SAMLNameID == nameID && (sessionIndex == "" || s.SAMLSessionIndex == sessionIndex) {
			delete(m.sessions, jti)
			n++
		}
	}
	m.sloHits += n
	return n, nil
}

type fakeOIDCIdP struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	kid           string
	omitEmailInID bool
	subOverride   string
	wrongNonce    string
	challenge     string
	nonce         string
}

func newFakeOIDCIdP(t *testing.T) *fakeOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	idp := &fakeOIDCIdP{key: key, kid: "oidc-k1"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", idp.handleDiscovery)
	mux.HandleFunc("GET /jwks.json", idp.handleJWKS)
	mux.HandleFunc("POST /token", idp.handleToken)
	mux.HandleFunc("GET /userinfo", idp.handleUserinfo)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (f *fakeOIDCIdP) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	if err := json.NewEncoder(w).Encode(map[string]string{
		"issuer":                 f.server.URL,
		"authorization_endpoint": f.server.URL + "/authorize",
		"token_endpoint":         f.server.URL + "/token",
		"userinfo_endpoint":      f.server.URL + "/userinfo",
		"jwks_uri":               f.server.URL + "/jwks.json",
		"end_session_endpoint":   f.server.URL + "/logout",
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *fakeOIDCIdP) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := f.key.PublicKey
	nB64 := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	if err := json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": f.kid, "n": nB64, "e": eB64,
		}},
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *fakeOIDCIdP) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	ver := r.PostFormValue("code_verifier")
	sum := sha256.Sum256([]byte(ver))
	gotCh := base64.RawURLEncoding.EncodeToString(sum[:])
	if f.challenge == "" || gotCh != f.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	nonceVal := f.nonce
	if f.wrongNonce != "" {
		nonceVal = f.wrongNonce
	}
	claims := jwt.MapClaims{
		"iss":   f.server.URL,
		"sub":   "user-sub-1",
		"aud":   "hermex-sso-app",
		"nonce": nonceVal,
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Unix(),
	}
	if !f.omitEmailInID {
		claims["email"] = "alice@example.test"
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = f.kid
	raw, err := tok.SignedString(f.key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := json.NewEncoder(w).Encode(map[string]string{
		"access_token": "acc-1",
		"token_type":   "Bearer",
		"id_token":     raw,
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (f *fakeOIDCIdP) handleUserinfo(w http.ResponseWriter, _ *http.Request) {
	sub := "user-sub-1"
	if f.subOverride != "" {
		sub = f.subOverride
	}
	if err := json.NewEncoder(w).Encode(map[string]string{
		"sub":   sub,
		"email": "alice@example.test",
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func TestOIDCSSOPKCEFlowUserinfoFallbackAndLogout(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	mgr := NewManager(newMemSSOStore())
	p := directory.SSOProvider{
		ID: 1, Slug: "idp", Name: "IdP", ProviderType: "oidc",
		Issuer: idp.server.URL, ClientID: "hermex-sso-app",
		ClientSecret: "sec-1", Scopes: "openid email", EmailClaim: "email",
	}
	if _, err := mgr.StartOIDCLogin(context.Background(), p, directory.SSOTargetWebmail, "https://mail.test/cb", "/"); err == nil {
		t.Fatal("expected SSRF guard to refuse loopback HTTP discovery")
	}

	mgr.AllowInternalForTests()
	stateParam := startOIDCTestAuth(t, mgr, idp, p, directory.SSOTargetWebmail, "https://mail.test/api/v1/auth/sso/idp/callback", "/mail")
	res, err := mgr.CompleteOIDCLogin(context.Background(), p, directory.SSOTargetWebmail, stateParam, "code-1")
	if err != nil {
		t.Fatalf("CompleteOIDCLogin: %v", err)
	}
	assertValidOIDCResult(t, res, "alice@example.test", "/mail")
	if _, err := mgr.CompleteOIDCLogin(context.Background(), p, directory.SSOTargetWebmail, stateParam, "code-1"); err == nil {
		t.Fatal("expected state replay rejection")
	}
	verifyOIDCLogoutURL(t, mgr, p, res.IDTokenHint)
}

func startOIDCTestAuth(t *testing.T, mgr *Manager, idp *fakeOIDCIdP, p directory.SSOProvider, target, redir, next string) string {
	t.Helper()
	authURL, err := mgr.StartOIDCLogin(context.Background(), p, target, redir, next)
	if err != nil {
		t.Fatalf("StartOIDCLogin: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE/state/nonce params: %v", q)
	}
	idp.challenge = q.Get("code_challenge")
	idp.nonce = q.Get("nonce")
	return q.Get("state")
}

func assertValidOIDCResult(t *testing.T, res LoginResult, wantEmail, wantNext string) {
	t.Helper()
	if res.Email != wantEmail || res.NextPath != wantNext || res.IDTokenHint == "" {
		t.Fatalf("unexpected OIDC result: %+v", res)
	}
}

func verifyOIDCLogoutURL(t *testing.T, mgr *Manager, p directory.SSOProvider, hint string) {
	t.Helper()
	logoutURL := mgr.OIDCLogoutURL(context.Background(), p, hint, "https://mail.test/login")
	lu, err := url.Parse(logoutURL)
	if err != nil || lu.Query().Get("id_token_hint") != hint {
		t.Fatalf("unexpected logout URL %q (err=%v)", logoutURL, err)
	}
}

func TestOIDCHostileNonceWrongAudienceAndUserinfoSubMismatch(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	mgr := NewManager(newMemSSOStore())
	mgr.AllowInternalForTests()
	p := directory.SSOProvider{
		ID: 2, Slug: "idp", Name: "IdP", ProviderType: "oidc",
		Issuer: idp.server.URL, ClientID: "hermex-sso-app", EmailClaim: "email",
	}

	st1 := startOIDCTestAuth(t, mgr, idp, p, directory.SSOTargetAdmin, "https://admin.test/cb", "/admin/ui/")
	idp.wrongNonce = "wrong-nonce-attack"
	if _, err := mgr.CompleteOIDCLogin(context.Background(), p, directory.SSOTargetAdmin, st1, "code-1"); err == nil {
		t.Fatal("expected nonce mismatch to reject id_token")
	}

	idp.wrongNonce = ""
	idp.omitEmailInID = true
	st2 := startOIDCTestAuth(t, mgr, idp, p, directory.SSOTargetAdmin, "https://admin.test/cb", "/admin/ui/")
	idp.subOverride = "other-user-sub"
	if _, err := mgr.CompleteOIDCLogin(context.Background(), p, directory.SSOTargetAdmin, st2, "code-2"); err == nil {
		t.Fatal("expected userinfo sub mismatch to fail")
	}

	idp.subOverride = ""
	st3 := startOIDCTestAuth(t, mgr, idp, p, directory.SSOTargetAdmin, "https://admin.test/cb", "/admin/ui/")
	res3, err := mgr.CompleteOIDCLogin(context.Background(), p, directory.SSOTargetAdmin, st3, "code-3")
	if err != nil || res3.Email != "alice@example.test" {
		t.Fatalf("expected userinfo fallback success, got %+v err=%v", res3, err)
	}
}
