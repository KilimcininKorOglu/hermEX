package oauth2auth

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

var allowedAsymmetricAlgs = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// Store defines the directory operations used by Verifier and Server.
type Store interface {
	keyStore
	ProvidersForUserDomain(user string) (providers []directory.OAuthProvider, allowBuiltin bool, err error)
	IsOAuthJTIActive(jti string, now int64) (grantID int64, active bool, err error)
	TouchOAuthGrant(grantID, now int64)
}

// Verifier implements directory.OAuthVerifier for both built-in hermEX JWTs
// and bound external OIDC/OAuth2 IdP tokens.
type Verifier struct {
	store    Store
	hostname string
	logger   *logging.Logger
	keys     *keyManager
	ext      *jwksCache
}

// NewVerifier creates a hybrid OAuth2 Bearer verifier.
func NewVerifier(store Store, hostname string, logger *logging.Logger) *Verifier {
	return &Verifier{
		store:    store,
		hostname: strings.ToLower(strings.TrimSpace(hostname)),
		logger:   logger,
		keys:     newKeyManager(store),
		ext:      newJWKSCache(false),
	}
}

// AllowInternalForTests permits loopback HTTP external IdP URLs in tests only.
func (v *Verifier) AllowInternalForTests() {
	v.ext = newJWKSCache(true)
}

// BuiltinIssuer returns the canonical HTTPS issuer URI for built-in tokens.
func (v *Verifier) BuiltinIssuer() string {
	h := v.hostname
	if h == "" {
		h = "localhost"
	}
	if strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") {
		return strings.TrimRight(h, "/")
	}
	return "https://" + h
}

// VerifyBearer validates an OAuth2 Bearer access token against built-in keys
// (when allowed for expectedUser's domain) or bound external IdPs.
func (v *Verifier) VerifyBearer(ctx context.Context, expectedUser, requiredScope, token string) (directory.OAuthPrincipal, error) {
	if strings.TrimSpace(token) == "" {
		return directory.OAuthPrincipal{}, errors.New("oauth2auth: empty bearer token")
	}
	providers, allowBuiltin, err := v.store.ProvidersForUserDomain(expectedUser)
	if err != nil {
		return directory.OAuthPrincipal{}, err
	}
	if allowBuiltin && strings.Count(token, ".") == 2 {
		if p, ok := v.tryVerifyBuiltin(token, requiredScope); ok {
			return p, nil
		}
	}
	for _, prov := range providers {
		if !prov.Enabled || prov.ProviderType == "builtin" {
			continue
		}
		if p, ok := v.tryVerifyExternal(ctx, prov, requiredScope, token); ok {
			return p, nil
		}
	}
	return directory.OAuthPrincipal{}, errors.New("oauth2auth: token rejected")
}

// VerifyBearerForMCP validates a Bearer access token for /mcp/user without a
// caller-supplied expectedUser. For external IdPs, an unverified email hint is
// used only to locate the domain's configured providers; signature verification
// runs next and the verified email claim must match the hint.
func (v *Verifier) VerifyBearerForMCP(ctx context.Context, token string) (directory.OAuthPrincipal, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return directory.OAuthPrincipal{}, errors.New("oauth2auth: empty bearer token")
	}
	if strings.Count(tok, ".") == 2 {
		if p, ok := v.tryVerifyBuiltinForMCP(tok); ok {
			return p, nil
		}
	}
	if p, ok := v.tryVerifyExternalForMCP(ctx, tok); ok {
		return p, nil
	}
	return directory.OAuthPrincipal{}, errors.New("oauth2auth: token rejected")
}

func (v *Verifier) tryVerifyBuiltinForMCP(token string) (directory.OAuthPrincipal, bool) {
	p, ok := v.tryVerifyBuiltin(token, "")
	if !ok {
		return directory.OAuthPrincipal{}, false
	}
	_, allowBuiltin, err := v.store.ProvidersForUserDomain(p.Email)
	if err != nil || !allowBuiltin {
		return directory.OAuthPrincipal{}, false
	}
	if !hasAnyMCPScope(p.Scopes) {
		return directory.OAuthPrincipal{}, false
	}
	return p, true
}

func (v *Verifier) tryVerifyExternalForMCP(ctx context.Context, token string) (directory.OAuthPrincipal, bool) {
	hintEmail := extractUnverifiedEmailHint(token)
	if hintEmail == "" {
		return directory.OAuthPrincipal{}, false
	}
	providers, _, err := v.store.ProvidersForUserDomain(hintEmail)
	if err != nil {
		return directory.OAuthPrincipal{}, false
	}
	for _, prov := range providers {
		if !prov.Enabled || prov.ProviderType == "builtin" {
			continue
		}
		p, ok := v.tryVerifyExternal(ctx, prov, "", token)
		if !ok {
			continue
		}
		if !strings.EqualFold(p.Email, hintEmail) || !hasAnyMCPScope(p.Scopes) {
			continue
		}
		return p, true
	}
	return directory.OAuthPrincipal{}, false
}

func extractUnverifiedEmailHint(token string) string {
	if strings.Count(token, ".") != 2 {
		return ""
	}
	p := jwt.NewParser()
	claims := jwt.MapClaims{}
	if _, _, err := p.ParseUnverified(token, claims); err != nil {
		return ""
	}
	return extractClaimEmail(claims, "email")
}

func hasAnyMCPScope(scopes []string) bool {
	for _, sc := range scopes {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sc)), "mcp:") {
			return true
		}
	}
	return false
}

func (v *Verifier) tryVerifyBuiltin(token, requiredScope string) (directory.OAuthPrincipal, bool) {
	claims, err := parseJWTWithKeyLookup(token, []string{"RS256"}, v.keys.lookupKey, v.BuiltinIssuer())
	if err != nil {
		return directory.OAuthPrincipal{}, false
	}
	jti, hasJTI := claims["jti"].(string)
	if !hasJTI || jti == "" {
		return directory.OAuthPrincipal{}, false
	}
	grantID, active, err := v.store.IsOAuthJTIActive(jti, time.Now().Unix())
	if err != nil || !active {
		return directory.OAuthPrincipal{}, false
	}
	scopes := extractScopes(claims)
	if !hasRequiredScope(scopes, requiredScope) {
		return directory.OAuthPrincipal{}, false
	}
	email := extractClaimEmail(claims, "email")
	if email == "" {
		return directory.OAuthPrincipal{}, false
	}
	v.store.TouchOAuthGrant(grantID, time.Now().Unix())
	return directory.OAuthPrincipal{
		Email:   email,
		Scopes:  scopes,
		Issuer:  v.BuiltinIssuer(),
		JTI:     jti,
		GrantID: grantID,
	}, true
}

func (v *Verifier) tryVerifyExternal(ctx context.Context, p directory.OAuthProvider, requiredScope, token string) (directory.OAuthPrincipal, bool) {
	if strings.TrimSpace(p.IntrospectionEndpoint) != "" {
		if claims, err := v.ext.introspect(ctx, p, token); err == nil {
			if princ, ok := principalFromClaims(claims, p, requiredScope); ok {
				return princ, true
			}
		}
	}
	if strings.Count(token, ".") != 2 {
		return directory.OAuthPrincipal{}, false
	}
	jwksURI, err := v.ext.resolveJWKSURI(ctx, p)
	if err != nil || jwksURI == "" {
		return directory.OAuthPrincipal{}, false
	}
	claims, err := v.verifyExternalJWT(ctx, p, jwksURI, token)
	if err != nil {
		return directory.OAuthPrincipal{}, false
	}
	return principalFromClaims(claims, p, requiredScope)
}

func (v *Verifier) verifyExternalJWT(ctx context.Context, p directory.OAuthProvider, jwksURI, token string) (jwt.MapClaims, error) {
	key, fallbacks, err := v.ext.getKey(ctx, jwksURI, extractUnverifiedKID(token))
	if err != nil {
		return nil, err
	}
	if key != nil {
		if claims, err := parseJWTWithSingleKey(token, allowedAsymmetricAlgs, key, p); err == nil {
			return claims, nil
		}
	}
	for _, fb := range fallbacks {
		if claims, err := parseJWTWithSingleKey(token, allowedAsymmetricAlgs, fb, p); err == nil {
			return claims, nil
		}
	}
	return nil, errors.New("oauth2auth: no matching JWKS key verified signature")
}

func parseJWTWithKeyLookup(token string, algs []string, lookup func(kid string) (crypto.PublicKey, bool), issuer string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(algs),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30 * time.Second),
		jwt.WithIssuer(issuer),
	}
	tok, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, okKid := t.Header["kid"].(string)
		if !okKid || kid == "" {
			return nil, errors.New("missing signing kid")
		}
		k, ok := lookup(kid)
		if !ok {
			return nil, errors.New("unknown signing kid")
		}
		return k, nil
	}, opts...)
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid JWT")
	}
	return claims, nil
}

func parseJWTWithSingleKey(token string, algs []string, key crypto.PublicKey, p directory.OAuthProvider) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(algs),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(30 * time.Second),
	}
	if strings.TrimSpace(p.Issuer) != "" {
		opts = append(opts, jwt.WithIssuer(strings.TrimRight(p.Issuer, "/")))
	}
	if strings.TrimSpace(p.Audience) != "" {
		opts = append(opts, jwt.WithAudience(strings.TrimSpace(p.Audience)))
	}
	tok, err := jwt.ParseWithClaims(token, claims, func(_ *jwt.Token) (any, error) {
		return key, nil
	}, opts...)
	if err == nil && tok.Valid {
		return claims, nil
	}
	if strings.HasSuffix(p.Issuer, "/") {
		opts[len(opts)-1] = jwt.WithIssuer(p.Issuer)
		claims2 := jwt.MapClaims{}
		tok2, err2 := jwt.ParseWithClaims(token, claims2, func(_ *jwt.Token) (any, error) {
			return key, nil
		}, opts...)
		if err2 == nil && tok2.Valid {
			return claims2, nil
		}
	}
	return nil, errors.New("invalid external JWT")
}

func extractUnverifiedKID(token string) string {
	p := jwt.NewParser()
	tok, _, err := p.ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return ""
	}
	kid, ok := tok.Header["kid"].(string)
	if !ok {
		return ""
	}
	return kid
}

func principalFromClaims(claims jwt.MapClaims, p directory.OAuthProvider, requiredScope string) (directory.OAuthPrincipal, bool) {
	if expVal, hasExp := claims["exp"].(float64); hasExp && int64(expVal)+30 < time.Now().Unix() {
		return directory.OAuthPrincipal{}, false
	}
	if !claimIssuerMatches(claims, p.Issuer) {
		return directory.OAuthPrincipal{}, false
	}
	if aud := strings.TrimSpace(p.Audience); aud != "" && !claimHasAudience(claims, aud) {
		return directory.OAuthPrincipal{}, false
	}
	scopes := extractScopes(claims)
	if !hasRequiredScope(scopes, requiredScope) {
		return directory.OAuthPrincipal{}, false
	}
	email := extractClaimEmail(claims, p.UsernameClaim)
	if email == "" {
		return directory.OAuthPrincipal{}, false
	}
	return directory.OAuthPrincipal{
		Email:  email,
		Scopes: scopes,
		Issuer: p.Issuer,
	}, true
}

func claimIssuerMatches(claims jwt.MapClaims, wantIssuer string) bool {
	iss := strings.TrimSpace(wantIssuer)
	if iss == "" {
		return true
	}
	gotIss, hasIss := claims["iss"].(string)
	if !hasIss || gotIss == "" {
		return true
	}
	return strings.EqualFold(strings.TrimRight(gotIss, "/"), strings.TrimRight(iss, "/"))
}

func claimHasAudience(claims jwt.MapClaims, want string) bool {
	aud, err := claims.GetAudience()
	if err != nil || len(aud) == 0 {
		return false
	}
	return slices.Contains(aud, want)
}

func extractClaimEmail(claims jwt.MapClaims, configuredClaim string) string {
	candidates := []string{configuredClaim, "email", "upn", "preferred_username", "sub"}
	for _, k := range candidates {
		if k == "" {
			continue
		}
		if val, ok := claims[k].(string); ok {
			trimmed := strings.ToLower(strings.TrimSpace(val))
			if strings.Contains(trimmed, "@") {
				return trimmed
			}
		}
	}
	return ""
}

func extractScopes(claims jwt.MapClaims) []string {
	var out []string
	if scp, ok := claims["scope"].(string); ok {
		out = append(out, strings.Fields(scp)...)
	}
	if scp, ok := claims["scp"].(string); ok {
		out = append(out, strings.Fields(scp)...)
	}
	if arr, ok := claims["scp"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

func hasRequiredScope(granted []string, required string) bool {
	reqLower := strings.ToLower(strings.TrimSpace(required))
	if reqLower == "" {
		return true
	}
	if len(granted) == 0 {
		return false
	}
	for _, g := range granted {
		gl := strings.ToLower(strings.TrimSpace(g))
		if strings.HasPrefix(reqLower, "mcp:") {
			if gl == reqLower {
				return true
			}
			continue
		}
		if gl == reqLower || gl == "mail" || gl == "full_access" || matchesExchangeScope(gl, reqLower) {
			return true
		}
	}
	return false
}

func matchesExchangeScope(granted, reqLower string) bool {
	switch reqLower {
	case "imap":
		return strings.HasSuffix(granted, "imap.accessasuser.all")
	case "pop3":
		return strings.HasSuffix(granted, "pop.accessasuser.all")
	case "smtp":
		return strings.HasSuffix(granted, "smtp.send")
	case "ews":
		return strings.HasSuffix(granted, "ews.accessasuser.all")
	case "eas", "activesync":
		return strings.HasSuffix(granted, "eas.accessasuser.all")
	}
	return false
}
