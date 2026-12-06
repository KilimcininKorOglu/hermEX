package directory

import (
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
)

// OAuthProvider configures an external OIDC/OAuth2 Identity Provider or the
// built-in OAuth2 metadata anchor.
type OAuthProvider struct {
	ID                    int64
	Name                  string
	ProviderType          string // "oidc", "oauth2", "builtin"
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
	IntrospectionEndpoint string
	ClientID              string
	ClientSecret          string // wrapped at rest with wrapOAuthProviderSecret
	Audience              string
	Scopes                string
	UsernameClaim         string
	Enabled               bool
	CreatedAt             int64
	UpdatedAt             int64
}

// OAuthDomainBinding attaches one domain to an OAuthProvider (or enables
// built-in tokens) and optionally requires OAuth for client protocols.
type OAuthDomainBinding struct {
	ID           int64
	DomainID     int64
	Domain       string
	ProviderID   int64
	ProviderName string
	UseBuiltin   bool
	RequireOAuth bool
	Enabled      bool
	CreatedAt    int64
	UpdatedAt    int64
}

// OAuthClient registers a built-in OAuth 2.0 application (Thunderbird,
// Outlook, mobile mail client, or confidential backend service).
type OAuthClient struct {
	ID           int64
	ClientID     string
	Name         string
	ClientSecret string // wrapped at rest with wrapOAuthClientSecret (empty for public PKCE)
	RedirectURIs string // newline or space separated allowed redirect URIs
	Scopes       string
	IsPublic     bool
	Enabled      bool
	CreatedAt    int64
	UpdatedAt    int64
}

// OAuthSigningKey stores an active or retiring RS256 keypair for built-in JWTs.
type OAuthSigningKey struct {
	KID        string
	Alg        string
	PrivatePEM string
	PublicPEM  string
	Active     bool
	CreatedAt  int64
}

// OAuthAuthCode represents a single-use RFC 6749 authorization code with PKCE.
type OAuthAuthCode struct {
	CodeHash            string
	ClientID            string
	UserID              int64
	RedirectURI         string
	Scopes              string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	ExpiresAt           int64
	Used                bool
}

// OAuthGrant records a user's authorized OAuth2 client session / refresh token.
type OAuthGrant struct {
	ID               int64
	UserID           int64
	UserEmail        string
	ClientID         string
	ClientName       string
	Scopes           string
	RefreshTokenHash string
	TokenJTI         string
	ExpiresAt        int64
	LastUsedAt       int64
	CreatedAt        int64
	Revoked          bool
}

var (
	// ErrOAuthProviderName indicates a missing or duplicate provider name.
	ErrOAuthProviderName = errors.New("directory: OAuth provider name is required and must be unique")
	// ErrOAuthProviderIssuer indicates an invalid issuer URL.
	ErrOAuthProviderIssuer = errors.New("directory: OAuth provider issuer must be a valid https URL (or loopback http)")
	// ErrOAuthClientID indicates an invalid or duplicate client_id.
	ErrOAuthClientID = errors.New("directory: OAuth client_id is required and must be unique")
	// ErrOAuthDomainBound indicates the domain already has an OAuth binding.
	ErrOAuthDomainBound = errors.New("directory: domain already has an OAuth binding")
)

func validateOAuthURL(raw string, required bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if required {
			return ErrOAuthProviderIssuer
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ErrOAuthProviderIssuer
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if strings.EqualFold(u.Scheme, "http") && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return nil
	}
	return ErrOAuthProviderIssuer
}

func (p *OAuthProvider) normalizeAndValidate() error {
	p.Name = capString(strings.TrimSpace(p.Name), 128)
	if p.Name == "" {
		return ErrOAuthProviderName
	}
	p.ProviderType = strings.ToLower(strings.TrimSpace(p.ProviderType))
	if p.ProviderType == "" {
		p.ProviderType = "oidc"
	}
	switch p.ProviderType {
	case "oidc", "oauth2", "builtin":
	default:
		return errors.New("directory: invalid provider_type (must be oidc, oauth2, or builtin)")
	}
	p.Issuer = capString(strings.TrimSpace(p.Issuer), 512)
	if err := validateOAuthURL(p.Issuer, true); err != nil {
		return err
	}
	for _, u := range []string{p.AuthorizationEndpoint, p.TokenEndpoint, p.JWKSURI, p.IntrospectionEndpoint} {
		if err := validateOAuthURL(u, false); err != nil {
			return err
		}
	}
	p.Scopes = strings.TrimSpace(p.Scopes)
	if p.Scopes == "" {
		p.Scopes = "openid email profile"
	}
	p.UsernameClaim = strings.TrimSpace(p.UsernameClaim)
	if p.UsernameClaim == "" {
		p.UsernameClaim = "email"
	}
	return nil
}

// CreateOAuthProvider stores a reusable OAuth/OIDC provider profile.
func (d *SQLDirectory) CreateOAuthProvider(p OAuthProvider) (int64, error) {
	if err := p.normalizeAndValidate(); err != nil {
		return 0, err
	}
	secret, err := d.wrapKey(wrapOAuthProviderSecret, p.ClientSecret)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO oauth_providers
		   (name, provider_type, issuer, authorization_endpoint, token_endpoint, jwks_uri, introspection_endpoint, client_id, client_secret, audience, scopes, username_claim, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.Name, p.ProviderType, p.Issuer, p.AuthorizationEndpoint, p.TokenEndpoint,
		p.JWKSURI, p.IntrospectionEndpoint, p.ClientID, secret, p.Audience,
		p.Scopes, p.UsernameClaim, boolInt(p.Enabled), now, now,
	)
	if isDuplicateKey(err) {
		return 0, ErrOAuthProviderName
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateOAuthProvider updates an existing OAuth/OIDC provider. Empty ClientSecret preserves existing secret.
func (d *SQLDirectory) UpdateOAuthProvider(p OAuthProvider) (bool, error) {
	if err := p.normalizeAndValidate(); err != nil {
		return false, err
	}
	existing, found, err := d.GetOAuthProvider(p.ID)
	if err != nil || !found {
		return false, err
	}
	plainSecret := p.ClientSecret
	if plainSecret == "" {
		plainSecret = existing.ClientSecret
	}
	secret, err := d.wrapKey(wrapOAuthProviderSecret, plainSecret)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`UPDATE oauth_providers
		    SET name = ?, provider_type = ?, issuer = ?, authorization_endpoint = ?, token_endpoint = ?,
		        jwks_uri = ?, introspection_endpoint = ?, client_id = ?, client_secret = ?, audience = ?,
		        scopes = ?, username_claim = ?, enabled = ?, updated_at = ?
		  WHERE id = ?`,
		p.Name, p.ProviderType, p.Issuer, p.AuthorizationEndpoint, p.TokenEndpoint,
		p.JWKSURI, p.IntrospectionEndpoint, p.ClientID, secret, p.Audience,
		p.Scopes, p.UsernameClaim, boolInt(p.Enabled), now, p.ID,
	)
	if isDuplicateKey(err) {
		return false, ErrOAuthProviderName
	}
	return err == nil, err
}

func (d *SQLDirectory) scanOAuthProvider(row interface{ Scan(...any) error }) (OAuthProvider, error) {
	var p OAuthProvider
	var rawSecret string
	var enabled int
	err := row.Scan(
		&p.ID, &p.Name, &p.ProviderType, &p.Issuer, &p.AuthorizationEndpoint,
		&p.TokenEndpoint, &p.JWKSURI, &p.IntrospectionEndpoint, &p.ClientID,
		&rawSecret, &p.Audience, &p.Scopes, &p.UsernameClaim, &enabled,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return OAuthProvider{}, err
	}
	unwrapped, err := d.unwrapKey(wrapOAuthProviderSecret, rawSecret)
	if err != nil {
		return OAuthProvider{}, err
	}
	p.ClientSecret = unwrapped.plain
	p.Enabled = enabled != 0
	return p, nil
}

// GetOAuthProvider returns one OAuthProvider by id.
func (d *SQLDirectory) GetOAuthProvider(id int64) (OAuthProvider, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, name, provider_type, issuer, authorization_endpoint, token_endpoint, jwks_uri, introspection_endpoint, client_id, client_secret, audience, scopes, username_claim, enabled, created_at, updated_at
		   FROM oauth_providers WHERE id = ?`, id,
	)
	p, err := d.scanOAuthProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthProvider{}, false, nil
	}
	return p, err == nil, err
}

// ListOAuthProviders lists all configured OAuth providers ordered by id.
func (d *SQLDirectory) ListOAuthProviders() (out []OAuthProvider, err error) {
	rows, err := d.db.Query(
		`SELECT id, name, provider_type, issuer, authorization_endpoint, token_endpoint, jwks_uri, introspection_endpoint, client_id, client_secret, audience, scopes, username_claim, enabled, created_at, updated_at
		   FROM oauth_providers ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		p, scanErr := d.scanOAuthProvider(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteOAuthProvider deletes one provider and cascading bindings.
func (d *SQLDirectory) DeleteOAuthProvider(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM oauth_providers WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// BindOAuthDomain binds a domain to an OAuthProvider (or replaces no existing binding).
func (d *SQLDirectory) BindOAuthDomain(b OAuthDomainBinding) (int64, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO oauth_domain_bindings (domain_id, provider_id, use_builtin, require_oauth, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		b.DomainID, b.ProviderID, boolInt(b.UseBuiltin), boolInt(b.RequireOAuth), boolInt(b.Enabled), now, now,
	)
	if isDuplicateKey(err) {
		return 0, ErrOAuthDomainBound
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateOAuthDomainBinding updates an existing domain OAuth binding.
func (d *SQLDirectory) UpdateOAuthDomainBinding(b OAuthDomainBinding) (bool, error) {
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`UPDATE oauth_domain_bindings
		    SET provider_id = ?, use_builtin = ?, require_oauth = ?, enabled = ?, updated_at = ?
		  WHERE id = ?`,
		b.ProviderID, boolInt(b.UseBuiltin), boolInt(b.RequireOAuth), boolInt(b.Enabled), now, b.ID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if n > 0 || err != nil {
		return n > 0, err
	}
	var count int
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM oauth_domain_bindings WHERE id = ?`, b.ID).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetOAuthDomainBinding fetches one binding by id.
func (d *SQLDirectory) GetOAuthDomainBinding(id int64) (OAuthDomainBinding, bool, error) {
	var b OAuthDomainBinding
	var useBuiltin, reqOAuth, enabled int
	err := d.db.QueryRow(
		`SELECT b.id, b.domain_id, d.domainname, b.provider_id, p.name, b.use_builtin, b.require_oauth, b.enabled, b.created_at, b.updated_at
		   FROM oauth_domain_bindings b
		   JOIN domains d ON d.id = b.domain_id
		   JOIN oauth_providers p ON p.id = b.provider_id
		  WHERE b.id = ?`, id,
	).Scan(&b.ID, &b.DomainID, &b.Domain, &b.ProviderID, &b.ProviderName, &useBuiltin, &reqOAuth, &enabled, &b.CreatedAt, &b.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthDomainBinding{}, false, nil
	}
	if err != nil {
		return OAuthDomainBinding{}, false, err
	}
	b.UseBuiltin = useBuiltin != 0
	b.RequireOAuth = reqOAuth != 0
	b.Enabled = enabled != 0
	return b, true, nil
}

// ListOAuthDomainBindings returns all OAuth domain bindings (optionally filtered by domainID > 0).
func (d *SQLDirectory) ListOAuthDomainBindings(domainID int64) (out []OAuthDomainBinding, err error) {
	query := `SELECT b.id, b.domain_id, d.domainname, b.provider_id, p.name, b.use_builtin, b.require_oauth, b.enabled, b.created_at, b.updated_at
		        FROM oauth_domain_bindings b
		        JOIN domains d ON d.id = b.domain_id
		        JOIN oauth_providers p ON p.id = b.provider_id`
	var rows *sql.Rows
	if domainID > 0 {
		rows, err = d.db.Query(query+` WHERE b.domain_id = ? ORDER BY b.id`, domainID)
	} else {
		rows, err = d.db.Query(query + ` ORDER BY b.id`)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var b OAuthDomainBinding
		var useBuiltin, reqOAuth, enabled int
		if scanErr := rows.Scan(&b.ID, &b.DomainID, &b.Domain, &b.ProviderID, &b.ProviderName, &useBuiltin, &reqOAuth, &enabled, &b.CreatedAt, &b.UpdatedAt); scanErr != nil {
			return nil, scanErr
		}
		b.UseBuiltin = useBuiltin != 0
		b.RequireOAuth = reqOAuth != 0
		b.Enabled = enabled != 0
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteOAuthDomainBinding removes a domain's OAuth binding by id.
func (d *SQLDirectory) DeleteOAuthDomainBinding(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM oauth_domain_bindings WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ProvidersForUserDomain returns enabled external OAuth providers applicable to
// user's email domain (matching domain binding if present, else all enabled
// external providers when no explicit binding restricts the domain).
func (d *SQLDirectory) ProvidersForUserDomain(user string) (providers []OAuthProvider, allowBuiltin bool, err error) {
	allowBuiltin = true
	if domain := emailDomainPart(user); domain != "" {
		if provs, ab, handled, bErr := d.boundProvidersForDomain(domain); handled || bErr != nil {
			return provs, ab, bErr
		}
	}
	all, err := d.ListOAuthProviders()
	if err != nil {
		return nil, allowBuiltin, err
	}
	for _, p := range all {
		if p.Enabled && p.ProviderType != "builtin" {
			providers = append(providers, p)
		}
	}
	return providers, allowBuiltin, nil
}

func emailDomainPart(addr string) string {
	login := strings.ToLower(strings.TrimSpace(addr))
	if at := strings.LastIndexByte(login, '@'); at >= 0 && at < len(login)-1 {
		return login[at+1:]
	}
	return ""
}

func (d *SQLDirectory) boundProvidersForDomain(domain string) ([]OAuthProvider, bool, bool, error) {
	b, found, err := d.bindingForDomainName(domain)
	if err != nil || !found {
		return nil, true, false, err
	}
	if !b.Enabled {
		return nil, false, true, nil
	}
	p, pFound, pErr := d.GetOAuthProvider(b.ProviderID)
	if pErr != nil || !pFound || !p.Enabled {
		return nil, b.UseBuiltin, true, pErr
	}
	return []OAuthProvider{p}, b.UseBuiltin, true, nil
}

func (d *SQLDirectory) bindingForDomainName(domain string) (OAuthDomainBinding, bool, error) {
	var id int64
	err := d.db.QueryRow(
		`SELECT b.id FROM oauth_domain_bindings b JOIN domains d ON d.id = b.domain_id WHERE LOWER(d.domainname) = ?`,
		domain,
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthDomainBinding{}, false, nil
	}
	if err != nil {
		return OAuthDomainBinding{}, false, err
	}
	return d.GetOAuthDomainBinding(id)
}

// CreateOAuthClient registers a built-in OAuth2 client application.
func (d *SQLDirectory) CreateOAuthClient(c OAuthClient) (int64, error) {
	c.ClientID = capString(strings.TrimSpace(c.ClientID), 128)
	c.Name = capString(strings.TrimSpace(c.Name), 128)
	if c.ClientID == "" || c.Name == "" {
		return 0, ErrOAuthClientID
	}
	if strings.TrimSpace(c.Scopes) == "" {
		c.Scopes = "openid email profile offline_access mail"
	}
	secret, err := d.wrapKey(wrapOAuthClientSecret, c.ClientSecret)
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	res, err := d.db.Exec(
		`INSERT INTO oauth_clients (client_id, name, client_secret, redirect_uris, scopes, is_public, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ClientID, c.Name, secret, strings.TrimSpace(c.RedirectURIs), c.Scopes, boolInt(c.IsPublic), boolInt(c.Enabled), now, now,
	)
	if isDuplicateKey(err) {
		return 0, ErrOAuthClientID
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateOAuthClient updates an existing OAuth2 client application.
func (d *SQLDirectory) UpdateOAuthClient(c OAuthClient) (bool, error) {
	c.ClientID = capString(strings.TrimSpace(c.ClientID), 128)
	c.Name = capString(strings.TrimSpace(c.Name), 128)
	if c.ClientID == "" || c.Name == "" {
		return false, ErrOAuthClientID
	}
	existing, found, err := d.GetOAuthClient(c.ID)
	if err != nil || !found {
		return false, err
	}
	plainSecret := c.ClientSecret
	if plainSecret == "" && !c.IsPublic {
		plainSecret = existing.ClientSecret
	}
	secret, err := d.wrapKey(wrapOAuthClientSecret, plainSecret)
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	_, err = d.db.Exec(
		`UPDATE oauth_clients SET client_id = ?, name = ?, client_secret = ?, redirect_uris = ?, scopes = ?, is_public = ?, enabled = ?, updated_at = ?
		  WHERE id = ?`,
		c.ClientID, c.Name, secret, strings.TrimSpace(c.RedirectURIs), c.Scopes, boolInt(c.IsPublic), boolInt(c.Enabled), now, c.ID,
	)
	if isDuplicateKey(err) {
		return false, ErrOAuthClientID
	}
	return err == nil, err
}

func (d *SQLDirectory) scanOAuthClient(row interface{ Scan(...any) error }) (OAuthClient, error) {
	var c OAuthClient
	var rawSecret string
	var isPub, enabled int
	if err := row.Scan(&c.ID, &c.ClientID, &c.Name, &rawSecret, &c.RedirectURIs, &c.Scopes, &isPub, &enabled, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return OAuthClient{}, err
	}
	unwrapped, err := d.unwrapKey(wrapOAuthClientSecret, rawSecret)
	if err != nil {
		return OAuthClient{}, err
	}
	c.ClientSecret = unwrapped.plain
	c.IsPublic = isPub != 0
	c.Enabled = enabled != 0
	return c, nil
}

// GetOAuthClient returns one client by numeric ID.
func (d *SQLDirectory) GetOAuthClient(id int64) (OAuthClient, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, client_id, name, client_secret, redirect_uris, scopes, is_public, enabled, created_at, updated_at
		   FROM oauth_clients WHERE id = ?`, id,
	)
	c, err := d.scanOAuthClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthClient{}, false, nil
	}
	return c, err == nil, err
}

// GetOAuthClientByClientID returns one client by public client_id string.
func (d *SQLDirectory) GetOAuthClientByClientID(clientID string) (OAuthClient, bool, error) {
	row := d.db.QueryRow(
		`SELECT id, client_id, name, client_secret, redirect_uris, scopes, is_public, enabled, created_at, updated_at
		   FROM oauth_clients WHERE client_id = ?`, strings.TrimSpace(clientID),
	)
	c, err := d.scanOAuthClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthClient{}, false, nil
	}
	return c, err == nil, err
}

// ListOAuthClients lists all registered OAuth2 clients.
func (d *SQLDirectory) ListOAuthClients() (out []OAuthClient, err error) {
	rows, err := d.db.Query(
		`SELECT id, client_id, name, client_secret, redirect_uris, scopes, is_public, enabled, created_at, updated_at
		   FROM oauth_clients ORDER BY id`,
	)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		c, scanErr := d.scanOAuthClient(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteOAuthClient removes an OAuth2 client by id.
func (d *SQLDirectory) DeleteOAuthClient(id int64) (bool, error) {
	res, err := d.db.Exec(`DELETE FROM oauth_clients WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SaveOAuthSigningKey stores an active RS256 signing key.
func (d *SQLDirectory) SaveOAuthSigningKey(k OAuthSigningKey) error {
	wrapped, err := d.wrapKey(wrapOAuthSigningKey, k.PrivatePEM)
	if err != nil {
		return err
	}
	_, err = d.db.Exec(
		`INSERT INTO oauth_signing_keys (kid, alg, private_pem, public_pem, active, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON DUPLICATE KEY UPDATE active = VALUES(active), public_pem = VALUES(public_pem)`,
		k.KID, k.Alg, wrapped, k.PublicPEM, boolInt(k.Active), k.CreatedAt,
	)
	return err
}

// ListOAuthSigningKeys returns signing keys ordered newest first.
func (d *SQLDirectory) ListOAuthSigningKeys() (out []OAuthSigningKey, err error) {
	rows, err := d.db.Query(`SELECT kid, alg, private_pem, public_pem, active, created_at FROM oauth_signing_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var k OAuthSigningKey
		var rawPriv string
		var active int
		if scanErr := rows.Scan(&k.KID, &k.Alg, &rawPriv, &k.PublicPEM, &active, &k.CreatedAt); scanErr != nil {
			return nil, scanErr
		}
		unwrapped, unErr := d.unwrapKey(wrapOAuthSigningKey, rawPriv)
		if unErr != nil {
			return nil, unErr
		}
		k.PrivatePEM = unwrapped.plain
		k.Active = active != 0
		out = append(out, k)
	}
	return out, rows.Err()
}

// StoreOAuthAuthCode persists a single-use PKCE authorization code.
func (d *SQLDirectory) StoreOAuthAuthCode(c OAuthAuthCode) error {
	_, err := d.db.Exec(
		`INSERT INTO oauth_auth_codes (code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, nonce, expires_at, used)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		c.CodeHash, c.ClientID, c.UserID, c.RedirectURI, c.Scopes, c.CodeChallenge, c.CodeChallengeMethod, c.Nonce, c.ExpiresAt,
	)
	return err
}

// ConsumeOAuthAuthCode atomically marks a valid unused code as used and returns it.
func (d *SQLDirectory) ConsumeOAuthAuthCode(codeHash string, now int64) (OAuthAuthCode, bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return OAuthAuthCode{}, false, err
	}
	defer rollbackTx(tx, &err)
	var c OAuthAuthCode
	var used int
	err = tx.QueryRow(
		`SELECT code_hash, client_id, user_id, redirect_uri, scopes, code_challenge, code_challenge_method, nonce, expires_at, used
		   FROM oauth_auth_codes WHERE code_hash = ? FOR UPDATE`, codeHash,
	).Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scopes, &c.CodeChallenge, &c.CodeChallengeMethod, &c.Nonce, &c.ExpiresAt, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthAuthCode{}, false, nil
	}
	if err != nil {
		return OAuthAuthCode{}, false, err
	}
	if used != 0 || c.ExpiresAt <= now {
		return OAuthAuthCode{}, false, nil
	}
	if _, err := tx.Exec(`UPDATE oauth_auth_codes SET used = 1 WHERE code_hash = ?`, codeHash); err != nil {
		return OAuthAuthCode{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return OAuthAuthCode{}, false, err
	}
	c.Used = true
	return c, true, nil
}

// CreateOAuthGrant records a new refreshable OAuth grant.
func (d *SQLDirectory) CreateOAuthGrant(g OAuthGrant) (int64, error) {
	res, err := d.db.Exec(
		`INSERT INTO oauth_grants (user_id, client_id, client_name, scopes, refresh_token_hash, token_jti, expires_at, last_used_at, created_at, revoked)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		g.UserID, g.ClientID, g.ClientName, g.Scopes, g.RefreshTokenHash, g.TokenJTI, g.ExpiresAt, g.LastUsedAt, g.CreatedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// RotateOAuthGrant swaps refresh token hash + jti only if not revoked/expired.
// Reusing a stale refresh hash detects replay and revokes the grant family.
func (d *SQLDirectory) RotateOAuthGrant(oldHash, newHash, newJTI string, newExpiresAt, now int64) (OAuthGrant, bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return OAuthGrant{}, false, err
	}
	defer rollbackTx(tx, &err)
	var g OAuthGrant
	var revoked int
	err = tx.QueryRow(
		`SELECT g.id, g.user_id, u.username, g.client_id, g.client_name, g.scopes, g.refresh_token_hash, g.token_jti, g.expires_at, g.last_used_at, g.created_at, g.revoked
		   FROM oauth_grants g JOIN users u ON u.id = g.user_id
		  WHERE g.refresh_token_hash = ? FOR UPDATE`, oldHash,
	).Scan(&g.ID, &g.UserID, &g.UserEmail, &g.ClientID, &g.ClientName, &g.Scopes, &g.RefreshTokenHash, &g.TokenJTI, &g.ExpiresAt, &g.LastUsedAt, &g.CreatedAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthGrant{}, false, nil
	}
	if err != nil {
		return OAuthGrant{}, false, err
	}
	g.Revoked = revoked != 0
	if g.Revoked || g.ExpiresAt <= now {
		return OAuthGrant{}, false, nil
	}
	if _, err := tx.Exec(
		`UPDATE oauth_grants SET refresh_token_hash = ?, token_jti = ?, expires_at = ?, last_used_at = ? WHERE id = ?`,
		newHash, newJTI, newExpiresAt, now, g.ID,
	); err != nil {
		return OAuthGrant{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return OAuthGrant{}, false, err
	}
	g.RefreshTokenHash, g.TokenJTI, g.ExpiresAt, g.LastUsedAt = newHash, newJTI, newExpiresAt, now
	return g, true, nil
}

// IsOAuthJTIActive verifies a built-in access token jti has an unrevoked, unexpired grant.
func (d *SQLDirectory) IsOAuthJTIActive(jti string, now int64) (int64, bool, error) {
	if strings.TrimSpace(jti) == "" {
		return 0, false, nil
	}
	var id, exp int64
	var revoked int
	err := d.db.QueryRow(
		`SELECT id, expires_at, revoked FROM oauth_grants WHERE token_jti = ?`, jti,
	).Scan(&id, &exp, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if revoked != 0 || exp <= now {
		return 0, false, nil
	}
	return id, true, nil
}

// TouchOAuthGrant updates last_used_at best-effort.
func (d *SQLDirectory) TouchOAuthGrant(grantID, now int64) {
	if grantID <= 0 {
		return
	}
	if _, err := d.db.Exec(`UPDATE oauth_grants SET last_used_at = ? WHERE id = ?`, now, grantID); err != nil {
		d.warn("directory.oauth_touch.fail", err, nil)
	}
}

// ListOAuthGrants lists grants, optionally filtered by user address.
func (d *SQLDirectory) ListOAuthGrants(user string) (out []OAuthGrant, err error) {
	query := `SELECT g.id, g.user_id, u.username, g.client_id, g.client_name, g.scopes, g.expires_at, g.last_used_at, g.created_at, g.revoked
		        FROM oauth_grants g JOIN users u ON u.id = g.user_id`
	var rows *sql.Rows
	if strings.TrimSpace(user) != "" {
		rows, err = d.db.Query(query+` WHERE LOWER(u.username) = ? AND g.revoked = 0 ORDER BY g.id DESC`, strings.ToLower(strings.TrimSpace(user)))
	} else {
		rows, err = d.db.Query(query + ` WHERE g.revoked = 0 ORDER BY g.id DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer closeRows(rows, &err)
	for rows.Next() {
		var g OAuthGrant
		var revoked int
		if scanErr := rows.Scan(&g.ID, &g.UserID, &g.UserEmail, &g.ClientID, &g.ClientName, &g.Scopes, &g.ExpiresAt, &g.LastUsedAt, &g.CreatedAt, &revoked); scanErr != nil {
			return nil, scanErr
		}
		g.Revoked = revoked != 0
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeOAuthGrantByID revokes a grant (when user != "", scoped strictly to that user).
func (d *SQLDirectory) RevokeOAuthGrantByID(user string, id int64) (bool, error) {
	if strings.TrimSpace(user) == "" {
		res, err := d.db.Exec(`UPDATE oauth_grants SET revoked = 1, refresh_token_hash = '' WHERE id = ? AND revoked = 0`, id)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n > 0, err
	}
	res, err := d.db.Exec(
		`UPDATE oauth_grants g JOIN users u ON u.id = g.user_id
		    SET g.revoked = 1, g.refresh_token_hash = ''
		  WHERE g.id = ? AND LOWER(u.username) = ? AND g.revoked = 0`,
		id, strings.ToLower(strings.TrimSpace(user)),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// RevokeOAuthGrantByToken revokes a grant matching a refresh token hash or token jti.
func (d *SQLDirectory) RevokeOAuthGrantByToken(hashOrJTI string) (bool, error) {
	if strings.TrimSpace(hashOrJTI) == "" {
		return false, nil
	}
	res, err := d.db.Exec(
		`UPDATE oauth_grants SET revoked = 1, refresh_token_hash = ''
		  WHERE (refresh_token_hash = ? OR token_jti = ?) AND revoked = 0`,
		hashOrJTI, hashOrJTI,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PruneExpiredOAuth deletes expired auth codes and long-expired/revoked grants.
func (d *SQLDirectory) PruneExpiredOAuth(now int64) error {
	if _, err := d.db.Exec(`DELETE FROM oauth_auth_codes WHERE expires_at < ?`, now-300); err != nil {
		return err
	}
	if _, err := d.db.Exec(`DELETE FROM oauth_grants WHERE revoked = 1 OR expires_at < ?`, now-86400); err != nil {
		return err
	}
	return nil
}

// UserEmailByID returns a canonical active email address for a numeric user ID.
func (d *SQLDirectory) UserEmailByID(userID int64) (string, bool, error) {
	var email string
	err := d.db.QueryRow(`SELECT username FROM users WHERE id = ? AND address_status = 0`, userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return strings.ToLower(email), err == nil, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
