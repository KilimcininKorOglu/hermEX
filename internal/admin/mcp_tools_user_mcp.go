package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpUserMCPSettingsIn struct {
	Enabled            *bool `json:"enabled,omitempty"`
	AllowSend          *bool `json:"allow_send,omitempty"`
	AllowShared        *bool `json:"allow_shared,omitempty"`
	AllowPublicFolders *bool `json:"allow_public_folders,omitempty"`
	RateLimitPerMin    *int  `json:"rate_limit_per_min,omitempty"`
	MaxTokenTTLDays    *int  `json:"max_token_ttl_days,omitempty"`
	MaxBodyBytes       *int  `json:"max_body_bytes,omitempty"`
}

type mcpUserMCPTokenIDIn struct {
	ID int64 `json:"id"`
}

func (s *Server) registerUserMCPGovernanceTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_user_mcp_settings", "Show global personal user MCP (/mcp/user) governance settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/user-mcp-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_user_mcp_settings", "Configure global kill-switch, send/shared/public-folder ceilings, rate limit, max token TTL, and max body size for /mcp/user",
		func(in mcpUserMCPSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/user-mcp-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_user_mcp_tokens", "List active personal MCP Bearer tokens across all users",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/user-mcp-tokens", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_user_mcp_token", "Revoke a personal user MCP Bearer token by ID",
		func(in mcpUserMCPTokenIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/user-mcp-tokens/%d", in.ID), nil, nil
		})
}
