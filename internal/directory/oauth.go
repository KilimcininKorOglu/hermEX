package directory

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"hermex/internal/logging"
)

// OAuthPrincipal is the verified identity extracted from an OAuth 2.0 Bearer
// access token for SASL XOAUTH2 / OAUTHBEARER and HTTP Bearer authentication.
type OAuthPrincipal struct {
	Email   string
	Scopes  []string
	Issuer  string
	JTI     string
	GrantID int64
}

// OAuthVerifier verifies an OAuth 2.0 Bearer access token against built-in or
// bound external OIDC/JWKS/introspection providers for a given user/domain.
type OAuthVerifier interface {
	VerifyBearer(ctx context.Context, expectedUser, requiredScope, token string) (OAuthPrincipal, error)
}

// SetOAuthVerifier installs the runtime OAuth2 Bearer token verifier on SQLDirectory.
func (d *SQLDirectory) SetOAuthVerifier(v OAuthVerifier) {
	d.oauthVerifier = v
}

// BearerAuthenticator is the optional directory capability implemented by
// *SQLDirectory (and test fakes) for SASL XOAUTH2/OAUTHBEARER and HTTP Bearer.
type BearerAuthenticator interface {
	AuthenticateBearer(ctx context.Context, user, requiredScope, token string) (maildir string, canonUser string, ok bool)
	OAuthAvailable() bool
	OAuthDomainStatus(domain string) (available bool, required bool)
}

// AuthenticateBearer verifies a Bearer token and checks that the resolved user
// belongs to expectedUser (or derives the canonical user when expectedUser is ""),
// is active, not pending forced password change, and in an active domain.
func (d *SQLDirectory) AuthenticateBearer(ctx context.Context, expectedUser, requiredScope, token string) (string, string, bool) {
	if d.oauthVerifier == nil || strings.TrimSpace(token) == "" {
		return "", "", false
	}
	principal, err := d.oauthVerifier.VerifyBearer(ctx, expectedUser, requiredScope, token)
	if err != nil {
		return "", "", false
	}
	return d.authorizeBearerPrincipal(principal, expectedUser)
}

func (d *SQLDirectory) authorizeBearerPrincipal(principal OAuthPrincipal, expectedUser string) (string, string, bool) {
	resolvedEmail := strings.ToLower(strings.TrimSpace(principal.Email))
	if resolvedEmail == "" {
		return "", "", false
	}
	row, found, err := d.resolve(resolvedEmail)
	if err != nil || !found || !row.eligible() || row.mustChange {
		return "", "", false
	}
	if !d.domainAllowsIssuer(row.domainID, principal.Issuer, principal.GrantID > 0) {
		return "", "", false
	}
	canon := d.canonicalLower(resolvedEmail)
	if !expectedUserMatches(d, expectedUser, canon) {
		return "", "", false
	}
	d.touchLastLogin(row.id)
	return d.storePath(row.maildir), canon, true
}

func (d *SQLDirectory) canonicalLower(email string) string {
	if canon, ok := d.CanonicalLogin(email); ok && canon != "" {
		return strings.ToLower(strings.TrimSpace(canon))
	}
	return email
}

func expectedUserMatches(d *SQLDirectory, expectedUser, canon string) bool {
	if strings.TrimSpace(expectedUser) == "" {
		return true
	}
	expCanon, okExp := d.CanonicalLogin(expectedUser)
	return okExp && strings.EqualFold(expCanon, canon)
}

func (d *SQLDirectory) domainAllowsIssuer(domainID int64, issuer string, isBuiltin bool) bool {
	var useBuiltin, enabled int
	var boundIssuer string
	err := d.db.QueryRow(
		`SELECT b.use_builtin, b.enabled, p.issuer
		   FROM oauth_domain_bindings b
		   JOIN oauth_providers p ON p.id = b.provider_id
		  WHERE b.domain_id = ?`, domainID,
	).Scan(&useBuiltin, &enabled, &boundIssuer)
	if errors.Is(err, sql.ErrNoRows) {
		return true
	}
	if err != nil || enabled == 0 {
		return false
	}
	if isBuiltin {
		return useBuiltin != 0
	}
	return strings.EqualFold(strings.TrimRight(boundIssuer, "/"), strings.TrimRight(strings.TrimSpace(issuer), "/"))
}

// AuthenticateClientBearerContext verifies an OAuth2 Bearer token and enforces
// conditional access policies for protocol and clientIP.
func AuthenticateClientBearerContext(ctx context.Context, auth any, expectedUser, requiredScope, token, protocol, clientIP string) (string, string, bool) {
	path, canon, ok := AuthenticateClientBearer(ctx, auth, expectedUser, requiredScope, token)
	if !ok {
		return "", "", false
	}
	dec := CheckConditionalAccess(auth, ConditionalAccessInput{
		User: canon, Protocol: protocol, AuthMethod: "oauth2", ClientIP: clientIP,
	})
	if !dec.Allowed {
		if d, isSQL := auth.(*SQLDirectory); isSQL {
			d.warn("auth.conditional_access.denied", nil, logging.Fields{"user": canon, "protocol": protocol, "method": "oauth2", "reason": dec.Reason, "policy_id": dec.PolicyID})
		}
		return "", "", false
	}
	return path, canon, true
}

// AuthenticateClientBearer delegates to BearerAuthenticator when auth supports it.
func AuthenticateClientBearer(ctx context.Context, auth any, expectedUser, requiredScope, token string) (string, string, bool) {
	b, ok := auth.(BearerAuthenticator)
	if !ok {
		return "", "", false
	}
	return b.AuthenticateBearer(ctx, expectedUser, requiredScope, token)
}

// OAuthAvailable reports whether OAuth2 login mechanisms should be advertised.
func (d *SQLDirectory) OAuthAvailable() bool {
	if d.oauthVerifier == nil {
		return false
	}
	var count int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM oauth_providers WHERE enabled = 1`).Scan(&count); err == nil && count > 0 {
		return true
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM oauth_clients WHERE enabled = 1`).Scan(&count); err == nil && count > 0 {
		return true
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM oauth_domain_bindings WHERE enabled = 1`).Scan(&count); err == nil && count > 0 {
		return true
	}
	return false
}

// OAuthAvailable checks whether auth supports OAuth2 Bearer logins.
func OAuthAvailable(auth any) bool {
	if b, ok := auth.(BearerAuthenticator); ok {
		return b.OAuthAvailable()
	}
	return false
}

// DomainRequiresOAuth reports whether the user's domain requires OAuth2 for
// client mail protocols, blocking password/app-password fallback. It resolves
// the user record so aliases also inherit their owning domain's policy.
func (d *SQLDirectory) DomainRequiresOAuth(user string) (bool, error) {
	login := strings.ToLower(strings.TrimSpace(user))
	if row, found, err := d.resolve(login); err == nil && found {
		var req int
		qErr := d.db.QueryRow(
			`SELECT b.require_oauth FROM oauth_domain_bindings b
			  WHERE b.domain_id = ? AND b.enabled = 1`, row.domainID,
		).Scan(&req)
		if errors.Is(qErr, sql.ErrNoRows) {
			return false, nil
		}
		if qErr != nil {
			return false, qErr
		}
		return req != 0, nil
	}
	at := strings.LastIndexByte(login, '@')
	if at < 0 || at == len(login)-1 {
		return false, nil
	}
	_, req := d.OAuthDomainStatus(login[at+1:])
	return req, nil
}

// OAuthDomainStatus reports whether OAuth2 is available and/or required for domain.
func (d *SQLDirectory) OAuthDomainStatus(domain string) (available bool, required bool) {
	dom := strings.ToLower(strings.TrimSpace(domain))
	if dom == "" {
		return d.OAuthAvailable(), false
	}
	var useBuiltin, reqOAuth, bEnabled int
	err := d.db.QueryRow(
		`SELECT b.use_builtin, b.require_oauth, b.enabled
		   FROM oauth_domain_bindings b
		   JOIN domains d ON d.id = b.domain_id
		  WHERE LOWER(d.domainname) = ? AND d.domain_status = 0`,
		dom,
	).Scan(&useBuiltin, &reqOAuth, &bEnabled)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			d.warn("directory.oauth_domain_status.fail", err, nil)
		}
		return d.OAuthAvailable(), false
	}
	if bEnabled == 0 {
		return false, false
	}
	return true, reqOAuth != 0
}
