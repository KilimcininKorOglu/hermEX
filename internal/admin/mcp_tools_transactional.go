package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpTxKeyIDIn struct {
	ID int64 `json:"id"`
}

type mcpTxKeyUsageIn struct {
	ID    int64 `json:"id"`
	Hours int   `json:"hours,omitempty"`
}

type mcpTxKeyCreateIn struct {
	Name            string   `json:"name"`
	ScopeType       string   `json:"scope_type"`
	ScopeID         int64    `json:"scope_id"`
	AllowedSenders  []string `json:"allowed_senders,omitempty"`
	HourlyQuota     int      `json:"hourly_quota,omitempty"`
	DefaultPriority int      `json:"default_priority,omitempty"`
	ExpiresDays     int      `json:"expires_days,omitempty"`
}

type mcpTxKeyUpdateIn struct {
	ID              int64     `json:"id"`
	Name            *string   `json:"name,omitempty"`
	AllowedSenders  *[]string `json:"allowed_senders,omitempty"`
	HourlyQuota     *int      `json:"hourly_quota,omitempty"`
	DefaultPriority *int      `json:"default_priority,omitempty"`
	Enabled         *bool     `json:"enabled,omitempty"`
	ExpiresAt       *int64    `json:"expires_at,omitempty"`
}

type mcpTxKeyStatusIn struct {
	ID      int64 `json:"id"`
	Enabled bool  `json:"enabled"`
}

func (s *Server) registerTransactionalMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_transactional_keys",
		"List scoped transactional mail API keys visible to the caller",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/transactional-keys", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_transactional_key",
		"Create a domain- or organization-scoped transactional mail API key for HTTP Send API and SMTP submission",
		func(in mcpTxKeyCreateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/transactional-keys", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_transactional_key",
		"Show metadata and current-hour usage for one transactional mail API key",
		func(in mcpTxKeyIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/transactional-keys/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_transactional_key",
		"Update name, allowed senders, hourly quota, default priority, enabled status, or expiry of a transactional mail API key",
		func(in mcpTxKeyUpdateIn) (string, string, any, error) {
			return http.MethodPatch, "/admin/transactional-keys/" + strconv.FormatInt(in.ID, 10), in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_transactional_key_status",
		"Enable or disable a transactional mail API key",
		func(in mcpTxKeyStatusIn) (string, string, any, error) {
			en := in.Enabled
			return http.MethodPatch, "/admin/transactional-keys/" + strconv.FormatInt(in.ID, 10), map[string]any{"enabled": en}, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "get_transactional_key_usage",
		"Show hourly recipient usage buckets for one transactional mail API key",
		func(in mcpTxKeyUsageIn) (string, string, any, error) {
			q := ""
			if in.Hours > 0 {
				q = "?hours=" + strconv.Itoa(in.Hours)
			}
			return http.MethodGet, "/admin/transactional-keys/" + strconv.FormatInt(in.ID, 10) + "/usage" + q, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_transactional_key",
		"Revoke and delete a transactional mail API key immediately",
		func(in mcpTxKeyIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/transactional-keys/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "prune_transactional_state",
		"Prune expired transactional hourly usage buckets (>48h) and idempotency keys (>24h)",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/transactional-keys/prune", map[string]any{}, nil
		})
}
