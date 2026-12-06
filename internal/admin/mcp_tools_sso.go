package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSSOProviderIn struct {
	ID                       int64  `json:"id,omitempty"`
	Slug                     string `json:"slug,omitempty"`
	Name                     string `json:"name,omitempty"`
	ProviderType             string `json:"provider_type,omitempty"`
	Enabled                  *bool  `json:"enabled,omitempty"`
	WebmailEnabled           *bool  `json:"webmail_enabled,omitempty"`
	AdminEnabled             *bool  `json:"admin_enabled,omitempty"`
	EnforceLocal2FA          *bool  `json:"enforce_local_2fa,omitempty"`
	DisablePasswordLogin     *bool  `json:"disable_password_login,omitempty"`
	Issuer                   string `json:"issuer,omitempty"`
	AuthorizationEndpoint    string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint            string `json:"token_endpoint,omitempty"`
	UserinfoEndpoint         string `json:"userinfo_endpoint,omitempty"`
	JWKSURI                  string `json:"jwks_uri,omitempty"`
	EndSessionEndpoint       string `json:"end_session_endpoint,omitempty"`
	ClientID                 string `json:"client_id,omitempty"`
	ClientSecret             string `json:"client_secret,omitempty"`
	Scopes                   string `json:"scopes,omitempty"`
	EmailClaim               string `json:"email_claim,omitempty"`
	SAMLIdPEntityID          string `json:"saml_idp_entity_id,omitempty"`
	SAMLSSOURL               string `json:"saml_sso_url,omitempty"`
	SAMLSLOURL               string `json:"saml_slo_url,omitempty"`
	SAMLIdPCertsPEM          string `json:"saml_idp_certs_pem,omitempty"`
	SAMLNameIDFormat         string `json:"saml_name_id_format,omitempty"`
	SAMLEmailAttribute       string `json:"saml_email_attribute,omitempty"`
	SAMLSignRequests         *bool  `json:"saml_sign_requests,omitempty"`
	SAMLWantAssertionsSigned *bool  `json:"saml_want_assertions_signed,omitempty"`
	SAMLMetadataURL          string `json:"saml_metadata_url,omitempty"`
}

type mcpImportSSOMetadataIn struct {
	ID          int64  `json:"id"`
	MetadataXML string `json:"metadata_xml,omitempty"`
	MetadataURL string `json:"metadata_url,omitempty"`
}

type mcpBindSSODomainIn struct {
	DomainID   int64  `json:"domain_id,omitempty"`
	Domain     string `json:"domain,omitempty"`
	ProviderID int64  `json:"provider_id"`
	EnforceSSO *bool  `json:"enforce_sso,omitempty"`
	Enabled    *bool  `json:"enabled,omitempty"`
}

type mcpUpdateSSOBindingIn struct {
	ID         int64 `json:"id"`
	ProviderID int64 `json:"provider_id,omitempty"`
	EnforceSSO *bool `json:"enforce_sso,omitempty"`
	Enabled    *bool `json:"enabled,omitempty"`
}

func (s *Server) registerSSOMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerSSOProviderMCPTools(srv, sess)
	s.registerSSOBindingMCPTools(srv, sess)
}

func (s *Server) registerSSOProviderMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_sso_providers", "List configured Web SSO (OIDC / OAuth2 / SAML 2.0) providers",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sso/providers", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_sso_provider", "Create a Web SSO identity provider profile",
		func(in mcpSSOProviderIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sso/providers", ssoProviderMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_sso_provider", "Update a Web SSO identity provider profile",
		func(in mcpSSOProviderIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/sso/providers/%d", in.ID), ssoProviderMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_sso_provider", "Delete a Web SSO identity provider profile",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/sso/providers/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "import_sso_metadata", "Import SAML 2.0 IdP metadata XML or URL into a provider",
		func(in mcpImportSSOMetadataIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			body := map[string]any{"metadata_xml": in.MetadataXML, "metadata_url": in.MetadataURL}
			return http.MethodPost, fmt.Sprintf("/admin/sso/providers/%d/import-metadata", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "rotate_sso_sp_key", "Rotate the SAML 2.0 SP certificate and private key for a provider",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/sso/providers/%d/rotate-sp-key", in.ID), nil, nil
		})
}

func (s *Server) registerSSOBindingMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_sso_bindings", "List domain Web SSO bindings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sso/bindings", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "bind_sso_domain", "Bind a domain to a Web SSO provider",
		func(in mcpBindSSODomainIn) (string, string, any, error) {
			domID, err := s.resolveMCPDomainID(in.DomainID, in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			body := map[string]any{
				"domain_id":   domID,
				"provider_id": in.ProviderID,
				"enforce_sso": in.EnforceSSO,
				"enabled":     in.Enabled,
			}
			return http.MethodPost, "/admin/sso/bindings", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_sso_binding", "Update a domain Web SSO binding",
		func(in mcpUpdateSSOBindingIn) (string, string, any, error) {
			body := map[string]any{
				"provider_id": in.ProviderID,
				"enforce_sso": in.EnforceSSO,
				"enabled":     in.Enabled,
			}
			return http.MethodPut, fmt.Sprintf("/admin/sso/bindings/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_sso_binding", "Remove a domain Web SSO binding",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/sso/bindings/%d", in.ID), nil, nil
		})
}

func (s *Server) resolveMCPDomainID(domID int64, domain string) (int64, error) {
	if domID > 0 || strings.TrimSpace(domain) == "" {
		return domID, nil
	}
	resolved, err := s.resolveDomainID(domain)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(resolved, 10, 64)
}

func ssoProviderMCPBody(in mcpSSOProviderIn) map[string]any {
	return map[string]any{
		"slug":                        in.Slug,
		"name":                        in.Name,
		"provider_type":               in.ProviderType,
		"enabled":                     in.Enabled,
		"webmail_enabled":             in.WebmailEnabled,
		"admin_enabled":               in.AdminEnabled,
		"enforce_local_2fa":           in.EnforceLocal2FA,
		"disable_password_login":      in.DisablePasswordLogin,
		"issuer":                      in.Issuer,
		"authorization_endpoint":      in.AuthorizationEndpoint,
		"token_endpoint":              in.TokenEndpoint,
		"userinfo_endpoint":           in.UserinfoEndpoint,
		"jwks_uri":                    in.JWKSURI,
		"end_session_endpoint":        in.EndSessionEndpoint,
		"client_id":                   in.ClientID,
		"client_secret":               in.ClientSecret,
		"scopes":                      in.Scopes,
		"email_claim":                 in.EmailClaim,
		"saml_idp_entity_id":          in.SAMLIdPEntityID,
		"saml_sso_url":                in.SAMLSSOURL,
		"saml_slo_url":                in.SAMLSLOURL,
		"saml_idp_certs_pem":          in.SAMLIdPCertsPEM,
		"saml_name_id_format":         in.SAMLNameIDFormat,
		"saml_email_attribute":        in.SAMLEmailAttribute,
		"saml_sign_requests":          in.SAMLSignRequests,
		"saml_want_assertions_signed": in.SAMLWantAssertionsSigned,
		"saml_metadata_url":           in.SAMLMetadataURL,
	}
}
