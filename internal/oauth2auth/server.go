package oauth2auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
)

const (
	// AuthCodeTTL bounds how long an authorization code stays valid.
	AuthCodeTTL = 5 * time.Minute
	// AccessTokenTTL bounds built-in OAuth2 JWT access tokens.
	AccessTokenTTL = 1 * time.Hour
	// RefreshTokenTTL bounds built-in OAuth2 refresh token grants.
	RefreshTokenTTL = 30 * 24 * time.Hour
)

// ServerStore is the persistence interface required by the built-in OAuth2
// Authorization Server.
type ServerStore interface {
	Store
	GetOAuthClientByClientID(clientID string) (directory.OAuthClient, bool, error)
	StoreOAuthAuthCode(c directory.OAuthAuthCode) error
	ConsumeOAuthAuthCode(codeHash string, now int64) (directory.OAuthAuthCode, bool, error)
	CreateOAuthGrant(g directory.OAuthGrant) (int64, error)
	RotateOAuthGrant(oldHash, newHash, newJTI string, newExpiresAt, now int64) (directory.OAuthGrant, bool, error)
	RevokeOAuthGrantByToken(hashOrJTI string) (bool, error)
	UserEmailByID(userID int64) (string, bool, error)
}

// Metadata describes RFC 8414 OAuth2 and OpenID Connect Discovery metadata.
type Metadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
}

// AuthorizeRequest holds validated RFC 6749 + RFC 7636 authorize parameters.
type AuthorizeRequest struct {
	Client              directory.OAuthClient
	RedirectURI         string
	Scopes              []string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
}

// TokenResponse represents RFC 6749 §5.1 + OIDC token response JSON.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
}

// Server provides the built-in hermEX OAuth 2.0 Authorization Server logic.
type Server struct {
	store    ServerStore
	verifier *Verifier
}

// NewServer creates a Server sharing verifier's keyManager and issuer settings.
func NewServer(store ServerStore, verifier *Verifier) *Server {
	return &Server{store: store, verifier: verifier}
}

// DiscoveryMetadata returns RFC 8414 / OIDC discovery JSON for issuer.
func (s *Server) DiscoveryMetadata() Metadata {
	iss := s.verifier.BuiltinIssuer()
	return Metadata{
		Issuer:                            iss,
		AuthorizationEndpoint:             iss + "/oauth2/authorize",
		TokenEndpoint:                     iss + "/oauth2/token",
		UserInfoEndpoint:                  iss + "/oauth2/userinfo",
		RevocationEndpoint:                iss + "/oauth2/revoke",
		JWKSURI:                           iss + "/.well-known/jwks.json",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_basic", "client_secret_post"},
		ScopesSupported: append([]string{
			"openid", "email", "profile", "offline_access",
			"mail", "imap", "pop3", "smtp", "sieve", "dav", "jmap", "ews", "eas", "mapi",
		}, directory.AllUserMCPScopes...),
	}
}

// JWKS returns public signing keys as a JSON Web Key Set.
func (s *Server) JWKS() (map[string]any, error) {
	keys, err := s.verifier.keys.JWKS()
	if err != nil {
		return nil, err
	}
	return map[string]any{"keys": keys}, nil
}

// ValidateAuthorize validates query parameters for GET /oauth2/authorize and
// POST /api/v1/oauth/authorize.
func (s *Server) ValidateAuthorize(q url.Values) (AuthorizeRequest, error) {
	if q.Get("response_type") != "code" {
		return AuthorizeRequest{}, errors.New("unsupported_response_type")
	}
	client, err := s.lookupEnabledClient(q.Get("client_id"))
	if err != nil {
		return AuthorizeRequest{}, err
	}
	redir := strings.TrimSpace(q.Get("redirect_uri"))
	if !redirectURIAllowed(client.RedirectURIs, redir) {
		return AuthorizeRequest{}, errors.New("invalid_redirect_uri")
	}
	challenge, method, err := validatePKCEParams(q, client.IsPublic)
	if err != nil {
		return AuthorizeRequest{}, err
	}
	requested := strings.Fields(q.Get("scope"))
	scopes := filterGrantedScopes(requested, strings.Fields(client.Scopes))
	if len(scopes) == 0 {
		if requestsMCPScope(requested) {
			return AuthorizeRequest{}, errors.New("invalid_scope")
		}
		scopes = []string{"mail"}
	}
	return AuthorizeRequest{
		Client:              client,
		RedirectURI:         redir,
		Scopes:              scopes,
		State:               q.Get("state"),
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		Nonce:               q.Get("nonce"),
	}, nil
}

func (s *Server) lookupEnabledClient(rawID string) (directory.OAuthClient, error) {
	client, found, err := s.store.GetOAuthClientByClientID(strings.TrimSpace(rawID))
	if err != nil || !found || !client.Enabled {
		return directory.OAuthClient{}, errors.New("invalid_client")
	}
	return client, nil
}

func validatePKCEParams(q url.Values, isPublic bool) (string, string, error) {
	challenge := strings.TrimSpace(q.Get("code_challenge"))
	method := strings.TrimSpace(q.Get("code_challenge_method"))
	if isPublic && (challenge == "" || method != "S256") {
		return "", "", errors.New("invalid_request: PKCE S256 required for public clients")
	}
	if method != "" && method != "S256" {
		return "", "", errors.New("invalid_request: only code_challenge_method=S256 is supported")
	}
	return challenge, method, nil
}

// IssueAuthorizationCode mints a single-use PKCE authorization code for userID.
func (s *Server) IssueAuthorizationCode(userID int64, req AuthorizeRequest) (string, error) {
	code, err := randomURLToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	row := directory.OAuthAuthCode{
		CodeHash:            HashOpaqueToken(code),
		ClientID:            req.Client.ClientID,
		UserID:              userID,
		RedirectURI:         req.RedirectURI,
		Scopes:              strings.Join(req.Scopes, " "),
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		Nonce:               req.Nonce,
		ExpiresAt:           now + int64(AuthCodeTTL.Seconds()),
	}
	if err := s.store.StoreOAuthAuthCode(row); err != nil {
		return "", err
	}
	return code, nil
}

// ExchangeCode exchanges an authorization_code (verifying client, redirect_uri,
// secret if confidential, and PKCE S256 verifier) for access + refresh + ID tokens.
func (s *Server) ExchangeCode(clientID, clientSecret, code, redirectURI, codeVerifier string) (TokenResponse, error) {
	client, err := s.verifyClientCredentials(clientID, clientSecret)
	if err != nil {
		return TokenResponse{}, err
	}
	authCode, err := s.consumeVerifiedAuthCode(client.ClientID, code, redirectURI, codeVerifier)
	if err != nil {
		return TokenResponse{}, err
	}
	email, okEmail, err := s.store.UserEmailByID(authCode.UserID)
	if err != nil || !okEmail {
		return TokenResponse{}, errors.New("invalid_grant")
	}
	return s.mintNewGrantTokens(authCode.UserID, email, client, authCode.Scopes, authCode.Nonce)
}

func (s *Server) consumeVerifiedAuthCode(clientID, code, redirectURI, codeVerifier string) (directory.OAuthAuthCode, error) {
	if strings.TrimSpace(code) == "" {
		return directory.OAuthAuthCode{}, errors.New("invalid_grant")
	}
	authCode, ok, err := s.store.ConsumeOAuthAuthCode(HashOpaqueToken(code), time.Now().Unix())
	if err != nil || !ok || authCode.ClientID != clientID || authCode.RedirectURI != redirectURI {
		return directory.OAuthAuthCode{}, errors.New("invalid_grant")
	}
	if authCode.CodeChallenge != "" && !verifyPKCES256(codeVerifier, authCode.CodeChallenge) {
		return directory.OAuthAuthCode{}, errors.New("invalid_grant")
	}
	return authCode, nil
}

// Refresh rotates a refresh_token grant and returns fresh access + refresh JWTs.
func (s *Server) Refresh(clientID, clientSecret, refreshToken string) (TokenResponse, error) {
	client, err := s.verifyClientCredentials(clientID, clientSecret)
	if err != nil {
		return TokenResponse{}, err
	}
	if strings.TrimSpace(refreshToken) == "" {
		return TokenResponse{}, errors.New("invalid_grant")
	}
	newRefresh, err := randomURLToken(32)
	if err != nil {
		return TokenResponse{}, err
	}
	newJTI, err := randomURLToken(16)
	if err != nil {
		return TokenResponse{}, err
	}
	now := time.Now().Unix()
	grant, ok, err := s.store.RotateOAuthGrant(
		HashOpaqueToken(refreshToken),
		HashOpaqueToken(newRefresh),
		newJTI,
		now+int64(RefreshTokenTTL.Seconds()),
		now,
	)
	if err != nil || !ok || grant.ClientID != client.ClientID {
		return TokenResponse{}, errors.New("invalid_grant")
	}
	return s.signTokenPair(grant.UserEmail, client.ClientID, grant.Scopes, newJTI, newRefresh, "")
}

// Revoke invalidates an access or refresh token per RFC 7009.
func (s *Server) Revoke(token string) error {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return nil
	}
	// If it looks like a JWT access token, also revoke by jti claim.
	if strings.Count(tok, ".") == 2 {
		if claims, err := parseJWTWithKeyLookup(tok, []string{"RS256"}, s.verifier.keys.lookupKey, s.verifier.BuiltinIssuer()); err == nil {
			if jti, ok := claims["jti"].(string); ok && jti != "" {
				if _, revErr := s.store.RevokeOAuthGrantByToken(jti); revErr != nil {
					return revErr
				}
			}
		}
	}
	_, err := s.store.RevokeOAuthGrantByToken(HashOpaqueToken(tok))
	return err
}

func (s *Server) verifyClientCredentials(clientID, clientSecret string) (directory.OAuthClient, error) {
	client, found, err := s.store.GetOAuthClientByClientID(clientID)
	if err != nil || !found || !client.Enabled {
		return directory.OAuthClient{}, errors.New("invalid_client")
	}
	if !client.IsPublic {
		if subtle.ConstantTimeCompare([]byte(client.ClientSecret), []byte(clientSecret)) != 1 {
			return directory.OAuthClient{}, errors.New("invalid_client")
		}
	}
	return client, nil
}

func (s *Server) mintNewGrantTokens(userID int64, email string, client directory.OAuthClient, scopes, nonce string) (TokenResponse, error) {
	jti, err := randomURLToken(16)
	if err != nil {
		return TokenResponse{}, err
	}
	refresh := ""
	refreshHash := ""
	if slices.Contains(strings.Fields(scopes), "offline_access") {
		refresh, err = randomURLToken(32)
		if err != nil {
			return TokenResponse{}, err
		}
		refreshHash = HashOpaqueToken(refresh)
	}
	now := time.Now().Unix()
	_, err = s.store.CreateOAuthGrant(directory.OAuthGrant{
		UserID:           userID,
		ClientID:         client.ClientID,
		ClientName:       client.Name,
		Scopes:           scopes,
		RefreshTokenHash: refreshHash,
		TokenJTI:         jti,
		ExpiresAt:        now + int64(RefreshTokenTTL.Seconds()),
		LastUsedAt:       now,
		CreatedAt:        now,
	})
	if err != nil {
		return TokenResponse{}, err
	}
	return s.signTokenPair(email, client.ClientID, scopes, jti, refresh, nonce)
}

func (s *Server) signTokenPair(email, clientID, scopes, jti, refresh, nonce string) (TokenResponse, error) {
	kp, err := s.verifier.keys.currentKey()
	if err != nil {
		return TokenResponse{}, err
	}
	now := time.Now()
	exp := now.Add(AccessTokenTTL)
	iss := s.verifier.BuiltinIssuer()
	accessClaims := jwt.MapClaims{
		"iss":   iss,
		"sub":   email,
		"email": email,
		"aud":   clientID,
		"scope": scopes,
		"jti":   jti,
		"iat":   now.Unix(),
		"exp":   exp.Unix(),
	}
	at := jwt.NewWithClaims(jwt.SigningMethodRS256, accessClaims)
	at.Header["kid"] = kp.kid
	accessStr, err := at.SignedString(kp.priv)
	if err != nil {
		return TokenResponse{}, err
	}
	resp := TokenResponse{
		AccessToken:  accessStr,
		TokenType:    "Bearer",
		ExpiresIn:    int64(AccessTokenTTL.Seconds()),
		RefreshToken: refresh,
		Scope:        scopes,
	}
	if slices.Contains(strings.Fields(scopes), "openid") {
		idClaims := jwt.MapClaims{
			"iss":   iss,
			"sub":   email,
			"email": email,
			"aud":   clientID,
			"iat":   now.Unix(),
			"exp":   exp.Unix(),
		}
		if nonce != "" {
			idClaims["nonce"] = nonce
		}
		it := jwt.NewWithClaims(jwt.SigningMethodRS256, idClaims)
		it.Header["kid"] = kp.kid
		if idStr, idErr := it.SignedString(kp.priv); idErr == nil {
			resp.IDToken = idStr
		}
	}
	return resp, nil
}

// HashOpaqueToken returns the hex SHA-256 digest of a random code or refresh token.
func HashOpaqueToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomURLToken(bytesLen int) (string, error) {
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func verifyPKCES256(verifier, expectedChallenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedChallenge)) == 1
}

func redirectURIAllowed(allowedList, got string) bool {
	if got == "" {
		return false
	}
	gotU, err := url.Parse(got)
	if err != nil {
		return false
	}
	for entry := range strings.FieldsSeq(strings.ReplaceAll(allowedList, ",", " ")) {
		if entry == got {
			return true
		}
		// RFC 8252 §7.3 loopback redirect URI may vary in ephemeral TCP port.
		if loopbackRedirectMatch(entry, gotU) {
			return true
		}
	}
	return false
}

func loopbackRedirectMatch(pattern string, gotU *url.URL) bool {
	pu, err := url.Parse(pattern)
	if err != nil || pu.Scheme != "http" || gotU.Scheme != "http" {
		return false
	}
	ph := strings.ToLower(pu.Hostname())
	gh := strings.ToLower(gotU.Hostname())
	if ph != gh || (ph != "localhost" && ph != "127.0.0.1" && ph != "::1") {
		return false
	}
	return pu.Port() == "" && pu.Path == gotU.Path
}

func filterGrantedScopes(requested, allowed []string) []string {
	if len(allowed) == 0 {
		return requested
	}
	var out []string
	for _, req := range requested {
		if slices.Contains(allowed, req) {
			out = append(out, req)
		}
	}
	return out
}

func requestsMCPScope(requested []string) bool {
	for _, sc := range requested {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sc)), "mcp:") {
			return true
		}
	}
	return false
}
