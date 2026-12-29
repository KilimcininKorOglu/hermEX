package admin

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpListExpiringGrantsIn struct {
	Owner     string `json:"owner,omitempty" jsonschema:"filter by mailbox owner email"`
	GrantType string `json:"grant_type,omitempty" jsonschema:"filter by type: forward, delegate, send_as, send_on_behalf"`
	Status    string `json:"status,omitempty" jsonschema:"filter by status: active, expired, revoked"`
}

type mcpExpiringGrantIDIn struct {
	ID int64 `json:"id"`
}

type mcpCreateExpiringGrantIn struct {
	OwnerUsername string `json:"owner_username"`
	GrantType     string `json:"grant_type" jsonschema:"forward, delegate, send_as, or send_on_behalf"`
	Target        string `json:"target"`
	ForwardType   int    `json:"forward_type,omitempty" jsonschema:"0 for CC (keep copy), 1 for redirect"`
	ExpiresAt     int64  `json:"expires_at" jsonschema:"Unix timestamp in seconds"`
	Reason        string `json:"reason,omitempty"`
	Access        string `json:"access,omitempty" jsonschema:"delegate folder access: read, write, none"`
}

type mcpExtendExpiringGrantIn struct {
	ID        int64 `json:"id"`
	ExpiresAt int64 `json:"expires_at" jsonschema:"new Unix timestamp in seconds"`
}

type mcpSetExpiringGrantSettingsIn struct {
	NotificationsEnabled         bool `json:"notifications_enabled"`
	PreExpiryWarningHours        int  `json:"pre_expiry_warning_hours"`
	MaxForwardDays               int  `json:"max_forward_days"`
	MaxDelegateDays              int  `json:"max_delegate_days"`
	RequireExpiryExternalForward bool `json:"require_expiry_external_forward"`
	AllowUserSelfForward         bool `json:"allow_user_self_forward"`
	AllowUserExternalForward     bool `json:"allow_user_external_forward"`
}

func (s *Server) registerExpiringGrantMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerExpiringGrantReadMCPTools(srv, sess)
	s.registerExpiringGrantWriteMCPTools(srv, sess)
}

func (s *Server) registerExpiringGrantReadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_expiring_grants",
		"List expiring forwards, delegates, send-as, and send-on-behalf grants",
		func(in mcpListExpiringGrantsIn) (string, string, any, error) {
			q := makeQuery(map[string]string{"owner": in.Owner, "grant_type": in.GrantType, "status": in.Status})
			return http.MethodGet, "/admin/expiring-grants" + q, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_expiring_grant",
		"Show one expiring grant record by ID",
		func(in mcpExpiringGrantIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/expiring-grants/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_expiring_grant_settings",
		"Show global expiration policy settings and guardrails",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/expiring-grants/settings", nil, nil
		})
}

func (s *Server) registerExpiringGrantWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_expiring_grant",
		"Create an expiring forward, delegate, send-as, or send-on-behalf grant",
		func(in mcpCreateExpiringGrantIn) (string, string, any, error) {
			return http.MethodPost, "/admin/expiring-grants", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "extend_expiring_grant",
		"Extend an active expiring grant forward to a later Unix timestamp",
		func(in mcpExtendExpiringGrantIn) (string, string, any, error) {
			return http.MethodPost, "/admin/expiring-grants/" + strconv.FormatInt(in.ID, 10) + "/extend", map[string]any{"expires_at": in.ExpiresAt}, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "revoke_expiring_grant",
		"Immediately revoke an active expiring grant and remove its underlying permission",
		func(in mcpExpiringGrantIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/expiring-grants/" + strconv.FormatInt(in.ID, 10) + "/revoke", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_expiring_grants_sweep",
		"Trigger an immediate pre-expiry reminder and expired grant revocation pass",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/expiring-grants/sweep", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_expiring_grant_settings",
		"Update global expiration policy settings and guardrails",
		func(in mcpSetExpiringGrantSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/expiring-grants/settings", in, nil
		})
}

func makeQuery(vals map[string]string) string {
	var parts []string
	for k, v := range vals {
		if v != "" {
			parts = append(parts, k+"="+pathEscape(v))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("?" + parts[0])
	for i := 1; i < len(parts); i++ {
		out.WriteString("&" + parts[i])
	}
	return out.String()
}
