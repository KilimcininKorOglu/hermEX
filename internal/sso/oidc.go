// Package sso implements external Web Single Sign-On (OpenID Connect 1.0,
// OAuth 2.0 Authorization Code + PKCE, and OASIS SAML 2.0 Service Provider + SLO)
// backed by shared SQL state for Webmail and the Admin Panel.
package sso

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
	"hermex/internal/oauth2auth"
	"hermex/internal/ssrfguard"
)

const (
	authStateTTL      = 10 * time.Minute
	discoveryCacheTTL = 5 * time.Minute
	maxHTTPBodyBytes  = 512 << 10
	samlClockSkew     = 2 * time.Minute
)

var allowedJWTAlgs = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// Store defines the persistence operations required by the Web SSO engine.
type Store interface {
	CreateSSOAuthState(st directory.SSOAuthState) error
	ConsumeSSOAuthState(stateHash string, providerID int64, target string, now int64) (directory.SSOAuthState, bool, error)
	RecordSAMLAssertionReplay(replayKey string, expiresAt int64) (bool, error)
	SaveSSOSession(sess directory.SSOSession) error
	GetSSOSession(sessionJTI string) (directory.SSOSession, bool, error)
	DeleteSSOSession(sessionJTI string) error
	TerminateSAMLSSOSessions(providerID int64, nameID, sessionIndex string) (int64, error)
}

// LoginResult returns the verified remote identity after an OIDC or SAML callback.
type LoginResult struct {
	Email            string
	NextPath         string
	IDTokenHint      string
	SAMLNameID       string
	SAMLNameIDFormat string
	SAMLSessionIndex string
}

// SPURLSet describes the concrete endpoint URLs for one portal's SSO routes.
type SPURLSet struct {
	EntityID    string
	MetadataURL string
	ACSURL      string
	SLOURL      string
}

type oidcMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

type cachedDiscovery struct {
	fetchedAt time.Time
	meta      oidcMetadata
}

type cachedJWKS struct {
	fetchedAt time.Time
	byKID     map[string]crypto.PublicKey
	all       []crypto.PublicKey
}

type oidcTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// Manager coordinates OIDC, OAuth 2.0, and SAML 2.0 SSO flows and caches external keys.
type Manager struct {
	store         Store
	http          *http.Client
	allowInternal bool
	mu            sync.RWMutex
	disc          map[string]cachedDiscovery
	jwks          map[string]cachedJWKS
}

// NewManager creates an SSO manager enforcing SSRF protections on outbound HTTP calls.
func NewManager(store Store) *Manager {
	tr := &http.Transport{DialContext: ssrfguard.GuardedDial(false)}
	return &Manager{
		store: store,
		http:  &http.Client{Timeout: 10 * time.Second, Transport: tr},
		disc:  make(map[string]cachedDiscovery),
		jwks:  make(map[string]cachedJWKS),
	}
}

// AllowInternalForTests permits loopback HTTP calls to test IdP servers.
func (m *Manager) AllowInternalForTests() {
	m.allowInternal = true
	m.http = &http.Client{Timeout: 10 * time.Second, Transport: http.DefaultTransport}
}

func randomURLToken(nbytes int) (string, error) {
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func s256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// StartOIDCLogin prepares PKCE + state + nonce in shared SQL storage and returns
// the IdP authorization URL to redirect the browser to.
func (m *Manager) StartOIDCLogin(ctx context.Context, p directory.SSOProvider, target, redirectURI, nextPath string) (string, error) {
	meta, err := m.resolveOIDCMetadata(ctx, p)
	if err != nil {
		return "", err
	}
	if meta.AuthorizationEndpoint == "" {
		return "", errors.New("sso: authorization_endpoint missing")
	}
	stateRaw, err := randomURLToken(24)
	if err != nil {
		return "", err
	}
	verifier, err := randomURLToken(36)
	if err != nil {
		return "", err
	}
	nonce, err := randomURLToken(18)
	if err != nil {
		return "", err
	}
	st := directory.SSOAuthState{
		StateHash:    directory.HashSSOKey(stateRaw),
		ProviderID:   p.ID,
		Target:       target,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		NextPath:     nextPath,
		ExpiresAt:    time.Now().Add(authStateTTL).Unix(),
	}
	if err := m.store.CreateSSOAuthState(st); err != nil {
		return "", err
	}
	return buildOIDCAuthURL(meta.AuthorizationEndpoint, p, redirectURI, stateRaw, verifier, nonce)
}

func buildOIDCAuthURL(authEP string, p directory.SSOProvider, redirectURI, stateRaw, verifier, nonce string) (string, error) {
	u, err := url.Parse(authEP)
	if err != nil {
		return "", err
	}
	scopes := strings.TrimSpace(p.Scopes)
	if scopes == "" {
		scopes = "openid email profile"
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scopes)
	q.Set("state", stateRaw)
	q.Set("code_challenge", s256Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	if p.ProviderType == "oidc" {
		q.Set("nonce", nonce)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CompleteOIDCLogin validates state, exchanges authorization code, verifies id_token
// and/or fetches userinfo, and returns the resolved identity email.
func (m *Manager) CompleteOIDCLogin(ctx context.Context, p directory.SSOProvider, target, stateRaw, code string) (LoginResult, error) {
	if strings.TrimSpace(stateRaw) == "" || strings.TrimSpace(code) == "" {
		return LoginResult{}, errors.New("sso: missing state or code parameter")
	}
	st, ok, err := m.store.ConsumeSSOAuthState(directory.HashSSOKey(stateRaw), p.ID, target, time.Now().Unix())
	if err != nil || !ok {
		return LoginResult{}, errors.New("sso: invalid or expired login state")
	}
	meta, err := m.resolveOIDCMetadata(ctx, p)
	if err != nil {
		return LoginResult{}, err
	}
	tokResp, err := m.exchangeCode(ctx, meta.TokenEndpoint, p, st.RedirectURI, code, st.CodeVerifier)
	if err != nil {
		return LoginResult{}, err
	}
	return m.resolveOIDCIdentity(ctx, p, meta, st, tokResp)
}

func (m *Manager) resolveOIDCIdentity(ctx context.Context, p directory.SSOProvider, meta oidcMetadata, st directory.SSOAuthState, tok oidcTokenResponse) (LoginResult, error) {
	var idClaims jwt.MapClaims
	if p.ProviderType == "oidc" || strings.TrimSpace(tok.IDToken) != "" {
		if strings.TrimSpace(tok.IDToken) == "" {
			return LoginResult{}, errors.New("sso: id_token missing in OIDC token response")
		}
		var err error
		idClaims, err = m.verifyIDToken(ctx, p, meta, tok.IDToken, st.Nonce)
		if err != nil {
			return LoginResult{}, err
		}
		if email := extractClaimEmail(idClaims, p.EmailClaim); email != "" {
			return LoginResult{Email: email, NextPath: st.NextPath, IDTokenHint: tok.IDToken}, nil
		}
	}
	email, err := m.fetchUserInfoEmail(ctx, p, meta, tok.AccessToken, idClaims)
	if err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Email: email, NextPath: st.NextPath, IDTokenHint: tok.IDToken}, nil
}

func (m *Manager) fetchUserInfoEmail(ctx context.Context, p directory.SSOProvider, meta oidcMetadata, accessToken string, idClaims jwt.MapClaims) (string, error) {
	if meta.UserinfoEndpoint == "" || strings.TrimSpace(accessToken) == "" {
		return "", errors.New("sso: missing email claim and no userinfo_endpoint available")
	}
	var ui map[string]any
	if err := m.getJSONBearer(ctx, meta.UserinfoEndpoint, accessToken, &ui); err != nil {
		return "", err
	}
	if idClaims != nil {
		idSub, _ := idClaims["sub"].(string)
		uiSub, _ := ui["sub"].(string)
		if idSub != "" && uiSub != "" && idSub != uiSub {
			return "", errors.New("sso: userinfo sub mismatch against id_token sub")
		}
	}
	email := extractClaimEmail(ui, p.EmailClaim)
	if email == "" {
		return "", errors.New("sso: configured email claim not found in userinfo")
	}
	return email, nil
}

func (m *Manager) exchangeCode(ctx context.Context, tokenEP string, p directory.SSOProvider, redirectURI, code, verifier string) (oidcTokenResponse, error) {
	if err := ssrfguard.ValidateURL(tokenEP, m.allowInternal); err != nil {
		return oidcTokenResponse{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", p.ClientID)
	form.Set("code_verifier", verifier)
	if p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEP, strings.NewReader(form.Encode()))
	if err != nil {
		return oidcTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	var out oidcTokenResponse
	if err := m.doJSONRequest(req, &out); err != nil {
		return oidcTokenResponse{}, err
	}
	if out.Error != "" {
		return oidcTokenResponse{}, fmt.Errorf("sso: token endpoint error: %s", out.Error)
	}
	return out, nil
}

func (m *Manager) verifyIDToken(ctx context.Context, p directory.SSOProvider, meta oidcMetadata, rawJWT, expectedNonce string) (jwt.MapClaims, error) {
	if meta.JWKSURI == "" {
		return nil, errors.New("sso: jwks_uri missing for id_token verification")
	}
	issuer := meta.Issuer
	if issuer == "" {
		issuer = p.Issuer
	}
	claims, err := m.parseJWTWithJWKS(ctx, meta.JWKSURI, rawJWT, issuer, p.ClientID)
	if err != nil {
		return nil, err
	}
	if err := checkNonceClaim(claims, expectedNonce); err != nil {
		return nil, err
	}
	return claims, nil
}

func checkNonceClaim(claims jwt.MapClaims, expected string) error {
	if expected == "" {
		return nil
	}
	got, _ := claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
		return errors.New("sso: id_token nonce mismatch")
	}
	return nil
}

func (m *Manager) parseJWTWithJWKS(ctx context.Context, jwksURI, rawJWT, issuer, clientID string) (jwt.MapClaims, error) {
	key, fallbacks, err := m.getJWKSKey(ctx, jwksURI, extractJWTKID(rawJWT))
	if err != nil {
		return nil, err
	}
	if key != nil {
		if c, err := parseJWTWithKey(rawJWT, key, issuer, clientID); err == nil {
			return c, nil
		}
	}
	for _, fb := range fallbacks {
		if c, err := parseJWTWithKey(rawJWT, fb, issuer, clientID); err == nil {
			return c, nil
		}
	}
	return nil, errors.New("sso: id_token signature verification failed")
}

func parseJWTWithKey(rawJWT string, key crypto.PublicKey, issuer, clientID string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(allowedJWTAlgs),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(samlClockSkew),
		jwt.WithAudience(clientID),
	}
	if issuer != "" {
		opts = append(opts, jwt.WithIssuer(issuer))
	}
	tok, err := jwt.ParseWithClaims(rawJWT, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, opts...)
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid jwt")
	}
	return claims, nil
}

// OIDCLogoutURL builds an RP-Initiated Logout redirect URL when supported by the provider.
func (m *Manager) OIDCLogoutURL(ctx context.Context, p directory.SSOProvider, idTokenHint, postLogoutRedirectURI string) string {
	if p.ProviderType != "oidc" {
		return ""
	}
	meta, err := m.resolveOIDCMetadata(ctx, p)
	if err != nil || meta.EndSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(meta.EndSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	if p.ClientID != "" {
		q.Set("client_id", p.ClientID)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (m *Manager) resolveOIDCMetadata(ctx context.Context, p directory.SSOProvider) (oidcMetadata, error) {
	meta := oidcMetadata{
		Issuer:                strings.TrimSpace(p.Issuer),
		AuthorizationEndpoint: strings.TrimSpace(p.AuthorizationEndpoint),
		TokenEndpoint:         strings.TrimSpace(p.TokenEndpoint),
		UserinfoEndpoint:      strings.TrimSpace(p.UserinfoEndpoint),
		JWKSURI:               strings.TrimSpace(p.JWKSURI),
		EndSessionEndpoint:    strings.TrimSpace(p.EndSessionEndpoint),
	}
	needsDiscovery := p.ProviderType == "oidc" &&
		(meta.AuthorizationEndpoint == "" || meta.TokenEndpoint == "" || meta.JWKSURI == "")
	if !needsDiscovery {
		return meta, nil
	}
	disc, err := m.fetchDiscovery(ctx, p.Issuer)
	if err != nil {
		return oidcMetadata{}, err
	}
	return mergeOIDCMetadata(meta, disc), nil
}

func mergeOIDCMetadata(cfg, disc oidcMetadata) oidcMetadata {
	if cfg.Issuer == "" {
		cfg.Issuer = disc.Issuer
	}
	if cfg.AuthorizationEndpoint == "" {
		cfg.AuthorizationEndpoint = disc.AuthorizationEndpoint
	}
	if cfg.TokenEndpoint == "" {
		cfg.TokenEndpoint = disc.TokenEndpoint
	}
	if cfg.UserinfoEndpoint == "" {
		cfg.UserinfoEndpoint = disc.UserinfoEndpoint
	}
	if cfg.JWKSURI == "" {
		cfg.JWKSURI = disc.JWKSURI
	}
	if cfg.EndSessionEndpoint == "" {
		cfg.EndSessionEndpoint = disc.EndSessionEndpoint
	}
	return cfg
}

func (m *Manager) fetchDiscovery(ctx context.Context, issuer string) (oidcMetadata, error) {
	m.mu.RLock()
	cached, ok := m.disc[issuer]
	m.mu.RUnlock()
	if ok && time.Since(cached.fetchedAt) < discoveryCacheTTL {
		return cached.meta, nil
	}
	discURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	if err := ssrfguard.ValidateURL(discURL, m.allowInternal); err != nil {
		return oidcMetadata{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcMetadata{}, err
	}
	var disc oidcMetadata
	if err := m.doJSONRequest(req, &disc); err != nil {
		return oidcMetadata{}, err
	}
	m.mu.Lock()
	m.disc[issuer] = cachedDiscovery{fetchedAt: time.Now(), meta: disc}
	m.mu.Unlock()
	return disc, nil
}

func (m *Manager) getJWKSKey(ctx context.Context, jwksURI, kid string) (crypto.PublicKey, []crypto.PublicKey, error) {
	now := time.Now()
	m.mu.RLock()
	entry, ok := m.jwks[jwksURI]
	m.mu.RUnlock()
	if ok && now.Sub(entry.fetchedAt) < discoveryCacheTTL {
		k := entry.byKID[kid]
		if k != nil || kid == "" {
			return k, entry.all, nil
		}
	}
	return m.refreshJWKS(ctx, jwksURI, kid)
}

func (m *Manager) refreshJWKS(ctx context.Context, jwksURI, kid string) (crypto.PublicKey, []crypto.PublicKey, error) {
	if err := ssrfguard.ValidateURL(jwksURI, m.allowInternal); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Keys []oauth2auth.JWK `json:"keys"`
	}
	if err := m.doJSONRequest(req, &doc); err != nil {
		return nil, nil, err
	}
	entry := cachedJWKS{fetchedAt: time.Now(), byKID: make(map[string]crypto.PublicKey)}
	for _, k := range doc.Keys {
		pub, err := oauth2auth.ParseJWKPublicKey(k)
		if err != nil {
			continue
		}
		entry.all = append(entry.all, pub)
		if k.Kid != "" {
			entry.byKID[k.Kid] = pub
		}
	}
	m.mu.Lock()
	m.jwks[jwksURI] = entry
	m.mu.Unlock()
	return entry.byKID[kid], entry.all, nil
}

func (m *Manager) getJSONBearer(ctx context.Context, rawURL, token string, out any) error {
	if err := ssrfguard.ValidateURL(rawURL, m.allowInternal); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	return m.doJSONRequest(req, out)
}

func (m *Manager) doJSONRequest(req *http.Request, out any) error {
	resp, err := m.http.Do(req)
	if err != nil {
		return err
	}
	defer closeHTTPBody(resp)
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sso: upstream HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(body, out)
}

func closeHTTPBody(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil || n >= 0 {
		if closeErr := resp.Body.Close(); closeErr != nil {
			return
		}
	}
}

func extractJWTKID(rawJWT string) string {
	hdrB64, _, ok := strings.Cut(rawJWT, ".")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(hdrB64)
	if err != nil {
		return ""
	}
	var hdr struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return ""
	}
	return hdr.Kid
}

func extractClaimEmail(claims map[string]any, configuredClaim string) string {
	candidates := []string{configuredClaim, "email", "upn", "preferred_username", "unique_name"}
	for _, key := range candidates {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if s, ok := claims[key].(string); ok {
			trimmed := strings.ToLower(strings.TrimSpace(s))
			if strings.Contains(trimmed, "@") {
				return trimmed
			}
		}
	}
	return ""
}
