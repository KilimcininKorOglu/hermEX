package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpCAIDIn struct {
	ID int64 `json:"id"`
}

type mcpCAStatusIn struct {
	ID      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
}

type mcpCAPolicyIn struct {
	ID                  int64    `json:"id,omitempty"`
	Name                string   `json:"name"`
	ScopeType           string   `json:"scope_type"`
	ScopeID             int64    `json:"scope_id"`
	Priority            int      `json:"priority,omitempty"`
	Enabled             bool     `json:"enabled"`
	Protocols           []string `json:"protocols,omitempty"`
	AllowedCIDRs        []string `json:"allowed_cidrs,omitempty"`
	BlockedCIDRs        []string `json:"blocked_cidrs,omitempty"`
	AllowedCountries    []string `json:"allowed_countries,omitempty"`
	BlockedCountries    []string `json:"blocked_countries,omitempty"`
	Require2FA          bool     `json:"require_2fa,omitempty"`
	RequirePasskey      bool     `json:"require_passkey,omitempty"`
	RequireOAuth2       bool     `json:"require_oauth2,omitempty"`
	BlockBasicAuth      bool     `json:"block_basic_auth,omitempty"`
	BlockBasicProtocols []string `json:"block_basic_protocols,omitempty"`
	ExemptSystemAdmin   bool     `json:"exempt_system_admin,omitempty"`
}

func (s *Server) registerConditionalAccessMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_conditional_access_policies",
		"List conditional access policies visible to the caller",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/conditional-access", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_conditional_access_policy",
		"Create an org-, domain-, or group-scoped conditional access policy",
		func(in mcpCAPolicyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/conditional-access", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_conditional_access_policy",
		"Show one conditional access policy",
		func(in mcpCAIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/conditional-access/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_conditional_access_policy",
		"Update an existing conditional access policy",
		func(in mcpCAPolicyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/conditional-access/" + strconv.FormatInt(in.ID, 10), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_conditional_access_status",
		"Enable or disable a conditional access policy",
		func(in mcpCAStatusIn) (string, string, any, error) {
			return http.MethodPost, "/admin/conditional-access/" + strconv.FormatInt(in.ID, 10) + "/toggle", map[string]bool{"enabled": in.Enabled}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_conditional_access_policy",
		"Delete a conditional access policy",
		func(in mcpCAIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/conditional-access/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "evaluate_conditional_access",
		"Dry-run conditional access policies for a user, protocol, auth method, and client IP",
		func(in directory.ConditionalAccessInput) (string, string, any, error) {
			return http.MethodPost, "/admin/conditional-access/evaluate", in, nil
		})
}
