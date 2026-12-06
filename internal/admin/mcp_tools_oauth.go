package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpOAuthProviderIn struct {
	ID                    int64  `json:"id,omitempty"`
	Name                  string `json:"name,omitempty"`
	ProviderType          string `json:"provider_type,omitempty"`
	Issuer                string `json:"issuer,omitempty"`
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	JWKSURI               string `json:"jwks_uri,omitempty"`
	IntrospectionEndpoint string `json:"introspection_endpoint,omitempty"`
	ClientID              string `json:"client_id,omitempty"`
	ClientSecret          string `json:"client_secret,omitempty"`
	Audience              string `json:"audience,omitempty"`
	Scopes                string `json:"scopes,omitempty"`
	UsernameClaim         string `json:"username_claim,omitempty"`
	Enabled               *bool  `json:"enabled,omitempty"`
}

type mcpBindOAuthDomainIn struct {
	DomainID     int64  `json:"domain_id,omitempty"`
	Domain       string `json:"domain,omitempty"`
	ProviderID   int64  `json:"provider_id"`
	UseBuiltin   *bool  `json:"use_builtin,omitempty"`
	RequireOAuth *bool  `json:"require_oauth,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty"`
}

type mcpUpdateOAuthBindingIn struct {
	ID           int64 `json:"id"`
	ProviderID   int64 `json:"provider_id,omitempty"`
	UseBuiltin   *bool `json:"use_builtin,omitempty"`
	RequireOAuth *bool `json:"require_oauth,omitempty"`
	Enabled      *bool `json:"enabled,omitempty"`
}

type mcpOAuthClientIn struct {
	ID           int64  `json:"id,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	Name         string `json:"name,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	RedirectURIs string `json:"redirect_uris,omitempty"`
	Scopes       string `json:"scopes,omitempty"`
	IsPublic     *bool  `json:"is_public,omitempty"`
	Enabled      *bool  `json:"enabled,omitempty"`
}

type mcpOAuthGrantsIn struct {
	Email string `json:"email"`
}

type mcpRevokeOAuthGrantIn struct {
	Email string `json:"email"`
	ID    int64  `json:"id"`
}

func (s *Server) registerOAuthMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerOAuthProviderMCPTools(srv, sess)
	s.registerOAuthBindingMCPTools(srv, sess)
	s.registerOAuthClientAndGrantMCPTools(srv, sess)
}

func (s *Server) registerOAuthProviderMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_oauth_providers", "List configured OAuth2/OIDC providers",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/oauth/providers", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_oauth_provider", "Create an OAuth2/OIDC provider profile",
		func(in mcpOAuthProviderIn) (string, string, any, error) {
			return http.MethodPost, "/admin/oauth/providers", oauthProviderMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_oauth_provider", "Update an OAuth2/OIDC provider profile",
		func(in mcpOAuthProviderIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/oauth/providers/%d", in.ID), oauthProviderMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_oauth_provider", "Delete an OAuth2/OIDC provider profile",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/oauth/providers/%d", in.ID), nil, nil
		})
}

func (s *Server) registerOAuthBindingMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_oauth_bindings", "List domain OAuth2 bindings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/oauth/bindings", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "bind_oauth_domain", "Bind a domain to an OAuth2 provider",
		func(in mcpBindOAuthDomainIn) (string, string, any, error) {
			domID := in.DomainID
			if domID <= 0 && strings.TrimSpace(in.Domain) != "" {
				resolved, err := s.resolveDomainID(in.Domain)
				if err != nil {
					return "", "", nil, err
				}
				domID, err = strconv.ParseInt(resolved, 10, 64)
				if err != nil {
					return "", "", nil, err
				}
			}
			body := map[string]any{
				"domain_id":     domID,
				"provider_id":   in.ProviderID,
				"use_builtin":   in.UseBuiltin,
				"require_oauth": in.RequireOAuth,
				"enabled":       in.Enabled,
			}
			return http.MethodPost, "/admin/oauth/bindings", body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_oauth_binding", "Update a domain OAuth2 binding",
		func(in mcpUpdateOAuthBindingIn) (string, string, any, error) {
			body := map[string]any{
				"provider_id":   in.ProviderID,
				"use_builtin":   in.UseBuiltin,
				"require_oauth": in.RequireOAuth,
				"enabled":       in.Enabled,
			}
			return http.MethodPut, fmt.Sprintf("/admin/oauth/bindings/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_oauth_binding", "Remove a domain OAuth2 binding",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/oauth/bindings/%d", in.ID), nil, nil
		})
}

func (s *Server) registerOAuthClientAndGrantMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_oauth_clients", "List built-in OAuth2 client applications",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/oauth/clients", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_oauth_client", "Register a built-in OAuth2 client application",
		func(in mcpOAuthClientIn) (string, string, any, error) {
			return http.MethodPost, "/admin/oauth/clients", oauthClientMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_oauth_client", "Update a built-in OAuth2 client application",
		func(in mcpOAuthClientIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/oauth/clients/%d", in.ID), oauthClientMCPBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_oauth_client", "Delete a built-in OAuth2 client application",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/oauth/clients/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_oauth_grants", "List OAuth2 grants for a user mailbox",
		func(in mcpOAuthGrantsIn) (string, string, any, error) {
			return http.MethodGet, "/admin/oauth/grants/" + pathEscape(in.Email), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "revoke_oauth_grant", "Revoke an active OAuth2 grant for a user mailbox",
		func(in mcpRevokeOAuthGrantIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/oauth/grants/%s/%d", pathEscape(in.Email), in.ID), nil, nil
		})
}

func oauthProviderMCPBody(in mcpOAuthProviderIn) map[string]any {
	return map[string]any{
		"name":                   in.Name,
		"provider_type":          in.ProviderType,
		"issuer":                 in.Issuer,
		"authorization_endpoint": in.AuthorizationEndpoint,
		"token_endpoint":         in.TokenEndpoint,
		"jwks_uri":               in.JWKSURI,
		"introspection_endpoint": in.IntrospectionEndpoint,
		"client_id":              in.ClientID,
		"client_secret":          in.ClientSecret,
		"audience":               in.Audience,
		"scopes":                 in.Scopes,
		"username_claim":         in.UsernameClaim,
		"enabled":                in.Enabled,
	}
}

func oauthClientMCPBody(in mcpOAuthClientIn) map[string]any {
	return map[string]any{
		"client_id":     in.ClientID,
		"name":          in.Name,
		"client_secret": in.ClientSecret,
		"redirect_uris": in.RedirectURIs,
		"scopes":        in.Scopes,
		"is_public":     in.IsPublic,
		"enabled":       in.Enabled,
	}
}
