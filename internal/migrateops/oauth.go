package migrateops

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ssrfguard"
)

const (
	// #nosec G101 -- public Google OAuth2 token endpoint URL, not a secret
	defaultGoogleTokenURL = "https://oauth2.googleapis.com/token"
	defaultGraphScope     = "https://graph.microsoft.com/.default"
	defaultEWSScope       = "https://outlook.office365.com/.default"
	defaultGoogleScopes   = "https://mail.google.com/ https://www.googleapis.com/auth/gmail.settings.basic https://www.googleapis.com/auth/gmail.settings.sharing https://www.googleapis.com/auth/calendar.readonly https://www.googleapis.com/auth/contacts.readonly https://www.googleapis.com/auth/tasks.readonly"
)

// OAuthConfig configures OAuth 2.0 access token acquisition for IMAP XOAUTH2,
// OAUTHBEARER, Microsoft Graph, Exchange EWS, and Google Workspace connectors.
type OAuthConfig struct {
	Mode               string
	TokenURL           string
	ClientID           string
	ClientSecret       string
	RefreshToken       string
	AccessToken        string
	Scopes             string
	ServiceAccountJSON string
	VerifyTLS          bool
	AllowInternal      bool
}

type cachedToken struct {
	token  string
	expiry time.Time
}

// TokenProvider acquires and caches OAuth 2.0 Bearer access tokens per subject.
type TokenProvider struct {
	cfg        OAuthConfig
	httpClient *http.Client
	mu         sync.Mutex
	cache      map[string]cachedToken
}

// NewMigrationHTTPClient builds an HTTP client protected against SSRF unless allowInternal is true.
func NewMigrationHTTPClient(verifyTLS, allowInternal bool, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	tr := &http.Transport{
		DialContext:         ssrfguard.GuardedDial(allowInternal),
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !verifyTLS, // #nosec G402 -- operator-configured migration endpoint TLS policy
			MinVersion:         tls.VersionTLS12,
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// NewTokenProvider constructs a TokenProvider from cfg.
func NewTokenProvider(cfg OAuthConfig) (*TokenProvider, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = inferOAuthMode(cfg)
	}
	cfg.Mode = mode
	if err := validateOAuthConfig(cfg); err != nil {
		return nil, err
	}
	return &TokenProvider{
		cfg:        cfg,
		httpClient: NewMigrationHTTPClient(cfg.VerifyTLS, cfg.AllowInternal, 30*time.Second),
		cache:      map[string]cachedToken{},
	}, nil
}

func inferOAuthMode(cfg OAuthConfig) string {
	switch {
	case strings.TrimSpace(cfg.ServiceAccountJSON) != "":
		return directory.MigrationAuthServiceAccount
	case strings.TrimSpace(cfg.RefreshToken) != "" && strings.TrimSpace(cfg.TokenURL) != "":
		return directory.MigrationAuthRefreshToken
	case strings.TrimSpace(cfg.ClientID) != "" && strings.TrimSpace(cfg.ClientSecret) != "" && strings.TrimSpace(cfg.TokenURL) != "":
		return directory.MigrationAuthClientCreds
	default:
		return "static"
	}
}

func validateOAuthConfig(cfg OAuthConfig) error {
	switch cfg.Mode {
	case "static", directory.MigrationAuthXOAUTH2, directory.MigrationAuthOAuthBearer:
		return validateTokenOrGrantPresent(cfg)
	case directory.MigrationAuthClientCreds:
		return validateClientCredentialsCfg(cfg)
	case directory.MigrationAuthRefreshToken:
		if strings.TrimSpace(cfg.TokenURL) == "" || strings.TrimSpace(cfg.RefreshToken) == "" {
			return errors.New("oauth: token_url and refresh_token are required for refresh_token flow")
		}
		return nil
	case directory.MigrationAuthServiceAccount:
		if strings.TrimSpace(cfg.ServiceAccountJSON) == "" {
			return errors.New("oauth: service_account_json is required for service_account flow")
		}
		return nil
	default:
		return fmt.Errorf("oauth: unsupported auth mode %q", cfg.Mode)
	}
}

func validateTokenOrGrantPresent(cfg OAuthConfig) error {
	if hasAnyNonEmpty(cfg.AccessToken, cfg.RefreshToken, cfg.ClientID, cfg.ServiceAccountJSON) {
		return nil
	}
	return errors.New("oauth: access_token, refresh_token, client credentials, or service_account_json is required")
}

func validateClientCredentialsCfg(cfg OAuthConfig) error {
	if hasAllNonEmpty(cfg.TokenURL, cfg.ClientID, cfg.ClientSecret) {
		return nil
	}
	return errors.New("oauth: token_url, client_id, and client_secret are required for client_credentials")
}

func hasAnyNonEmpty(vals ...string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func hasAllNonEmpty(vals ...string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) == "" {
			return false
		}
	}
	return true
}

// TokenProviderForEndpoint builds an OAuth TokenProvider for a directory MigrationEndpoint.
func TokenProviderForEndpoint(ep directory.MigrationEndpoint, extraToken string, allowInternal bool) (*TokenProvider, error) {
	tokenURL := strings.TrimSpace(ep.TokenURL)
	if tokenURL == "" && ep.Provider == directory.MigrationProviderM365Graph && strings.TrimSpace(ep.TenantID) != "" {
		tokenURL = "https://login.microsoftonline.com/" + url.PathEscape(strings.TrimSpace(ep.TenantID)) + "/oauth2/v2.0/token"
	}
	if tokenURL == "" && ep.Provider == directory.MigrationProviderGoogleWorkspace {
		tokenURL = defaultGoogleTokenURL
	}
	scopes := strings.TrimSpace(ep.Scopes)
	if scopes == "" {
		scopes = defaultScopesForProvider(ep.Provider)
	}
	mode := ep.AuthMode
	if strings.TrimSpace(ep.ServiceAccountJSON) == "" && strings.TrimSpace(extraToken) != "" && strings.TrimSpace(ep.ClientSecret) == "" {
		mode = "static"
	}
	return NewTokenProvider(OAuthConfig{
		Mode:               mode,
		TokenURL:           tokenURL,
		ClientID:           ep.ClientID,
		ClientSecret:       ep.ClientSecret,
		RefreshToken:       ep.Password,
		AccessToken:        extraToken,
		Scopes:             scopes,
		ServiceAccountJSON: ep.ServiceAccountJSON,
		VerifyTLS:          ep.VerifyTLS,
		AllowInternal:      allowInternal,
	})
}

func defaultScopesForProvider(provider string) string {
	switch provider {
	case directory.MigrationProviderM365Graph:
		return defaultGraphScope
	case directory.MigrationProviderExchangeEWS:
		return defaultEWSScope
	case directory.MigrationProviderGoogleWorkspace:
		return defaultGoogleScopes
	default:
		return ""
	}
}

// AccessToken returns a valid Bearer access token, refreshing or minting an RFC 7523 JWT assertion when needed.
func (tp *TokenProvider) AccessToken(ctx context.Context, subjectUser string) (string, error) {
	sub := strings.TrimSpace(subjectUser)
	if tok := tp.cachedValidToken(sub); tok != "" {
		return tok, nil
	}
	tok, exp, err := tp.fetchFreshToken(ctx, sub)
	if err != nil {
		return "", err
	}
	tp.storeCachedToken(sub, tok, exp)
	return tok, nil
}

func (tp *TokenProvider) cachedValidToken(sub string) string {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	ent, ok := tp.cache[sub]
	if ok && ent.token != "" && time.Now().Add(60*time.Second).Before(ent.expiry) {
		return ent.token
	}
	return ""
}

func (tp *TokenProvider) storeCachedToken(sub, tok string, expiresIn int64) {
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	tp.mu.Lock()
	tp.cache[sub] = cachedToken{token: tok, expiry: time.Now().Add(time.Duration(expiresIn) * time.Second)}
	tp.mu.Unlock()
}

func (tp *TokenProvider) fetchFreshToken(ctx context.Context, subjectUser string) (string, int64, error) {
	if tp.cfg.Mode == directory.MigrationAuthServiceAccount || strings.TrimSpace(tp.cfg.ServiceAccountJSON) != "" {
		return tp.exchangeServiceAccountJWT(ctx, subjectUser)
	}
	if tok := strings.TrimSpace(tp.cfg.AccessToken); tok != "" && tp.cfg.Mode == "static" {
		return tok, 3600, nil
	}
	if hasAllNonEmpty(tp.cfg.RefreshToken, tp.cfg.TokenURL) {
		return tp.exchangeRefreshToken(ctx)
	}
	if hasAllNonEmpty(tp.cfg.ClientID, tp.cfg.ClientSecret, tp.cfg.TokenURL) {
		return tp.exchangeClientCredentials(ctx)
	}
	if tok := strings.TrimSpace(tp.cfg.AccessToken); tok != "" {
		return tok, 3600, nil
	}
	return "", 0, errors.New("oauth: no valid token or grant configuration")
}

func (tp *TokenProvider) exchangeClientCredentials(ctx context.Context) (string, int64, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", tp.cfg.ClientID)
	form.Set("client_secret", tp.cfg.ClientSecret)
	if sc := strings.TrimSpace(tp.cfg.Scopes); sc != "" {
		form.Set("scope", sc)
	}
	return tp.postTokenForm(ctx, form)
}

func (tp *TokenProvider) exchangeRefreshToken(ctx context.Context) (string, int64, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", tp.cfg.RefreshToken)
	if tp.cfg.ClientID != "" {
		form.Set("client_id", tp.cfg.ClientID)
	}
	if tp.cfg.ClientSecret != "" {
		form.Set("client_secret", tp.cfg.ClientSecret)
	}
	if sc := strings.TrimSpace(tp.cfg.Scopes); sc != "" {
		form.Set("scope", sc)
	}
	return tp.postTokenForm(ctx, form)
}

type googleServiceAccount struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

func (tp *TokenProvider) exchangeServiceAccountJWT(ctx context.Context, subjectUser string) (string, int64, error) {
	var sa googleServiceAccount
	if err := json.Unmarshal([]byte(tp.cfg.ServiceAccountJSON), &sa); err != nil {
		return "", 0, fmt.Errorf("oauth: invalid service account json: %w", err)
	}
	tokenURL := strings.TrimSpace(tp.cfg.TokenURL)
	if tokenURL == "" {
		tokenURL = strings.TrimSpace(sa.TokenURI)
	}
	if tokenURL == "" {
		tokenURL = defaultGoogleTokenURL
	}
	scopes := strings.TrimSpace(tp.cfg.Scopes)
	if scopes == "" {
		scopes = defaultGoogleScopes
	}
	assertion, err := signRS256ServiceAccountJWT(sa.ClientEmail, sa.PrivateKey, subjectUser, scopes, tokenURL)
	if err != nil {
		return "", 0, err
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	return tp.postTokenFormToURL(ctx, tokenURL, form)
}

func signRS256ServiceAccountJWT(issuer, pemKey, subject, scopes, audience string) (string, error) {
	key, err := parseRSAPrivateKey(pemKey)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Unix()
	hdrJSON, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss":   issuer,
		"scope": scopes,
		"aud":   audience,
		"iat":   now,
		"exp":   now + 3600,
	}
	if strings.TrimSpace(subject) != "" {
		claims["sub"] = strings.TrimSpace(subject)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("oauth: sign service account jwt: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func parseRSAPrivateKey(rawPEM string) (*rsa.PrivateKey, error) {
	norm := strings.ReplaceAll(strings.TrimSpace(rawPEM), `\n`, "\n")
	block, rest := pem.Decode([]byte(norm))
	if block == nil && len(rest) == 0 {
		return nil, errors.New("oauth: empty or invalid PEM private key")
	}
	if block == nil {
		return nil, errors.New("oauth: invalid PEM block in service account private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oauth: parse private key: %w", err)
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("oauth: service account private key is not RSA")
	}
	return rsaKey, nil
}

func (tp *TokenProvider) postTokenForm(ctx context.Context, form url.Values) (string, int64, error) {
	return tp.postTokenFormToURL(ctx, tp.cfg.TokenURL, form)
}

func (tp *TokenProvider) postTokenFormToURL(ctx context.Context, endpoint string, form url.Values) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := tp.httpClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("oauth token request: %w", err)
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			return
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", 0, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if jErr := json.Unmarshal(raw, &out); jErr != nil && resp.StatusCode >= 400 {
		return "", 0, fmt.Errorf("oauth token HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode >= 400 || out.AccessToken == "" {
		return "", 0, fmt.Errorf("oauth token error (%d %s): %s", resp.StatusCode, out.Error, out.ErrorDesc)
	}
	return out.AccessToken, out.ExpiresIn, nil
}

// TestEndpointConnectivity validates credentials, TLS, and token exchange for ep.
func TestEndpointConnectivity(ctx context.Context, ep directory.MigrationEndpoint, allowInternal bool) (map[string]any, error) {
	if ep.Provider == directory.MigrationProviderIMAPXOAUTH2 {
		return testIMAPEndpoint(ctx, ep, allowInternal)
	}
	if ep.Provider == directory.MigrationProviderExchangeEWS && strings.TrimSpace(ep.ClientID) == "" && strings.TrimSpace(ep.Password) != "" {
		return testEWSBasicEndpoint(ctx, ep, allowInternal)
	}
	tp, err := TokenProviderForEndpoint(ep, "", allowInternal)
	if err != nil {
		return nil, err
	}
	tok, err := tp.AccessToken(ctx, ep.Username)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":           true,
		"provider":     ep.Provider,
		"token_prefix": capTokenPrefix(tok),
	}, nil
}

func capTokenPrefix(tok string) string {
	if len(tok) <= 8 {
		return "***"
	}
	return tok[:8] + "..."
}

func testIMAPEndpoint(ctx context.Context, ep directory.MigrationEndpoint, allowInternal bool) (map[string]any, error) {
	c, err := dialIMAP(ctx, ep.Host, ep.Port, ep.TLSMode, ep.VerifyTLS, allowInternal)
	if err != nil {
		return nil, err
	}
	defer func() {
		c.logout()
		if cerr := c.close(); cerr != nil {
			return
		}
	}()
	caps, err := c.capability()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":           true,
		"provider":     ep.Provider,
		"xoauth2":      caps["AUTH=XOAUTH2"],
		"oauthbearer":  caps["AUTH=OAUTHBEARER"],
		"capabilities": len(caps),
	}, nil
}

func testEWSBasicEndpoint(ctx context.Context, ep directory.MigrationEndpoint, allowInternal bool) (map[string]any, error) {
	client := NewMigrationHTTPClient(ep.VerifyTLS, allowInternal, 20*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.EndpointURL, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(ep.Username, ep.Password)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil {
			return
		}
	}()
	return map[string]any{
		"ok":          resp.StatusCode < 500,
		"provider":    ep.Provider,
		"http_status": resp.StatusCode,
	}, nil
}
