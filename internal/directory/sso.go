package directory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// TargetPortal identifies which login portal an SSO flow or session belongs to.
const (
	SSOTargetWebmail = "webmail"
	SSOTargetAdmin   = "admin"
)

// SSOProvider configures an external OIDC, OAuth 2.0, or SAML 2.0 Identity
// Provider for Webmail and/or Admin Panel single sign-on.
type SSOProvider struct {
	ID                       int64
	Slug                     string
	Name                     string
	ProviderType             string // "oidc", "oauth2", "saml2"
	Enabled                  bool
	WebmailEnabled           bool
	AdminEnabled             bool
	EnforceLocal2FA          bool
	DisablePasswordLogin     bool
	Issuer                   string
	AuthorizationEndpoint    string
	TokenEndpoint            string
	UserinfoEndpoint         string
	JWKSURI                  string
	EndSessionEndpoint       string
	ClientID                 string
	ClientSecret             string // wrapped at rest with wrapSSOClientSecret
	Scopes                   string
	EmailClaim               string
	SAMLIdPEntityID          string
	SAMLSSOURL               string
	SAMLSLOURL               string
	SAMLIdPCertsPEM          string
	SAMLSPCertPEM            string
	SAMLSPKeyPEM             string // wrapped at rest with wrapSSOSPKey
	SAMLNameIDFormat         string
	SAMLEmailAttribute       string
	SAMLSignRequests         bool
	SAMLWantAssertionsSigned bool
	SAMLMetadataURL          string
	CreatedAt                int64
	UpdatedAt                int64
}

// SSODomainBinding attaches one mail domain to an SSOProvider and optionally
// blocks local password logins for Webmail accounts under that domain.
type SSODomainBinding struct {
	ID           int64
	DomainID     int64
	Domain       string
	ProviderID   int64
	ProviderSlug string
	ProviderName string
	ProviderType string
	EnforceSSO   bool
	Enabled      bool
	CreatedAt    int64
	UpdatedAt    int64
}

// SSODomainPolicy summarizes active domain-level SSO routing and password gates.
type SSODomainPolicy struct {
	Bound        bool
	EnforceSSO   bool
	ProviderID   int64
	ProviderSlug string
	ProviderName string
	ProviderType string
}

// SSOAuthState holds one short-lived authentication request state across pods.
type SSOAuthState struct {
	StateHash    string
	ProviderID   int64
	Target       string
	RequestID    string
	Nonce        string
	CodeVerifier string
	RedirectURI  string
	NextPath     string
	ExpiresAt    int64
}

// SSOSession records a federated login bound to a hermEX web session JTI so
// logout and IdP-initiated SLO can correlate the remote session.
type SSOSession struct {
	SessionJTI        string
	ProviderID        int64
	Target            string
	UserID            int64
	UserEmail         string
	SAMLNameID        string
	SAMLNameIDFormat  string
	SAMLSessionIndex  string
	IDTokenHint       string // wrapped at rest with wrapSSOIDToken
	ExpiresAt         int64
	CreatedAt         int64
}

// SSOUserResolution returns the resolved active hermEX account for an SSO login.
type SSOUserResolution struct {
	UserID     int64
	Email      string
	Maildir    string
	MustChange bool
}

var (
	// ErrSSOProviderSlug indicates an invalid or duplicate provider slug.
	ErrSSOProviderSlug = errors.New("directory: SSO provider slug must contain [a-z0-9-] and be unique")
	// ErrSSOProviderConfig indicates missing or malformed SSO endpoint/metadata fields.
	ErrSSOProviderConfig = errors.New("directory: invalid SSO provider configuration or URL")
	// ErrSSODomainBound indicates the domain already has an SSO binding.
	ErrSSODomainBound = errors.New("directory: domain already has an SSO binding")
)

const defaultSAMLNameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"

// HashSSOKey computes the SHA-256 hex key used for transient state and replay tables.
func HashSSOKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func validSSOSlug(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		if !isSlugChar(s[i]) {
			return false
		}
	}
	return true
}

func isSlugChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func validateSSOURL(raw string, required bool) error {
	if err := validateOAuthURL(raw, required); err != nil {
		return ErrSSOProviderConfig
	}
	return nil
}

func (p *SSOProvider) normalizeAndValidate() error {
	p.Slug = strings.ToLower(strings.TrimSpace(p.Slug))
	if !validSSOSlug(p.Slug) {
		return ErrSSOProviderSlug
	}
	p.Name = capString(strings.TrimSpace(p.Name), 128)
	if p.Name == "" {
		return ErrSSOProviderConfig
	}
	p.ProviderType = strings.ToLower(strings.TrimSpace(p.ProviderType))
	if p.ProviderType == "" {
		p.ProviderType = "oidc"
	}
	p.applyDefaults()
	return p.validateByType()
}

func (p *SSOProvider) applyDefaults() {
	p.Issuer = capString(strings.TrimSpace(p.Issuer), 512)
	p.AuthorizationEndpoint = capString(strings.TrimSpace(p.AuthorizationEndpoint), 512)
	p.TokenEndpoint = capString(strings.TrimSpace(p.TokenEndpoint), 512)
	p.UserinfoEndpoint = capString(strings.TrimSpace(p.UserinfoEndpoint), 512)
	p.JWKSURI = capString(strings.TrimSpace(p.JWKSURI), 512)
	p.EndSessionEndpoint = capString(strings.TrimSpace(p.EndSessionEndpoint), 512)
	p.Scopes = capString(strings.TrimSpace(p.Scopes), 512)
	if p.Scopes == "" {
		p.Scopes = "openid email profile"
	}
	p.EmailClaim = capString(strings.TrimSpace(p.EmailClaim), 64)
	if p.EmailClaim == "" {
		p.EmailClaim = "email"
	}
	p.SAMLIdPEntityID = capString(strings.TrimSpace(p.SAMLIdPEntityID), 512)
	p.SAMLSSOURL = capString(strings.TrimSpace(p.SAMLSSOURL), 512)
	p.SAMLSLOURL = capString(strings.TrimSpace(p.SAMLSLOURL), 512)
	p.SAMLMetadataURL = capString(strings.TrimSpace(p.SAMLMetadataURL), 512)
	p.SAMLNameIDFormat = capString(strings.TrimSpace(p.SAMLNameIDFormat), 256)
	if p.SAMLNameIDFormat == "" {
		p.SAMLNameIDFormat = defaultSAMLNameIDFormat
	}
	p.SAMLEmailAttribute = capString(strings.TrimSpace(p.SAMLEmailAttribute), 256)
	if p.SAMLEmailAttribute == "" {
		p.SAMLEmailAttribute = "email"
	}
}

func (p *SSOProvider) validateByType() error {
	switch p.ProviderType {
	case "oidc", "oauth2":
		return p.validateOIDCSSO()
	case "saml2":
		return p.validateSAMLSSO()
	default:
		return ErrSSOProviderConfig
	}
}

func (p *SSOProvider) validateOIDCSSO() error {
	if p.ClientID == "" {
		return ErrSSOProviderConfig
	}
	if err := validateSSOURL(p.Issuer, p.ProviderType == "oidc"); err != nil {
		return err
	}
	if p.ProviderType == "oauth2" && (p.AuthorizationEndpoint == "" || p.TokenEndpoint == "" || p.UserinfoEndpoint == "") {
		return ErrSSOProviderConfig
	}
	urls := []string{p.AuthorizationEndpoint, p.TokenEndpoint, p.UserinfoEndpoint, p.JWKSURI, p.EndSessionEndpoint}
	for _, u := range urls {
		if err := validateSSOURL(u, false); err != nil {
			return err
		}
	}
	return nil
}

func (p *SSOProvider) validateSAMLSSO() error {
	if err := validateSSOURL(p.SAMLMetadataURL, false); err != nil {
		return err
	}
	// Allow creating a SAML provider directly from metadata URL or full IdP params.
	if p.SAMLSSOURL == "" && p.SAMLMetadataURL == "" {
		return ErrSSOProviderConfig
	}
	for _, u := range []string{p.SAMLSSOURL, p.SAMLSLOURL} {
		if err := validateSSOURL(u, false); err != nil {
			return err
		}
	}
	return nil
}

func validSSOTarget(target string) bool {
	return target == SSOTargetWebmail || target == SSOTargetAdmin
}
