package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpJITSettingsIn struct {
	Enabled            *bool    `json:"enabled,omitempty"`
	DefaultDurationMin *int     `json:"default_duration_min,omitempty"`
	MaxDurationMin     *int     `json:"max_duration_min,omitempty"`
	MinReasonLen       *int     `json:"min_reason_len,omitempty"`
	RequireApproval    *bool    `json:"require_approval,omitempty"`
	NotifyEnabled      *bool    `json:"notify_enabled,omitempty"`
	AllowedPermissions []string `json:"allowed_permissions,omitempty"`
}

type mcpJITIDIn struct {
	ID   int64  `json:"id"`
	Note string `json:"note,omitempty"`
}

type mcpJITEligIn struct {
	Username        string `json:"username"`
	Permission      string `json:"permission"`
	Params          string `json:"params,omitempty"`
	MaxDurationMin  int    `json:"max_duration_min,omitempty"`
	RequireApproval bool   `json:"require_approval,omitempty"`
	Note            string `json:"note,omitempty"`
}

type mcpJITListEligIn struct {
	UserID int64 `json:"user_id,omitempty"`
}

type mcpJITListGrantsIn struct {
	Status     string `json:"status,omitempty"`
	UserID     int64  `json:"user_id,omitempty"`
	Permission string `json:"permission,omitempty"`
}

type mcpJITGrantIn struct {
	Username    string `json:"username"`
	Permission  string `json:"permission"`
	Params      string `json:"params,omitempty"`
	DurationMin int    `json:"duration_min,omitempty"`
	Reason      string `json:"reason"`
}

func (s *Server) registerJITAccessMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerJITReadMCPTools(srv, sess)
	s.registerJITWriteMCPTools(srv, sess)
}

func (s *Server) registerJITReadMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_jit_settings",
		"Show global Just-In-Time (JIT) privileged access policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/jit/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_jit_eligibilities",
		"List standing JIT role eligibilities",
		func(in mcpJITListEligIn) (string, string, any, error) {
			uid := ""
			if in.UserID > 0 {
				uid = strconv.FormatInt(in.UserID, 10)
			}
			return http.MethodGet, "/admin/jit/eligibilities" + makeQuery(map[string]string{"user_id": uid}), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_jit_grants",
		"List active, pending, expired, denied, and revoked JIT grants",
		func(in mcpJITListGrantsIn) (string, string, any, error) {
			uid := ""
			if in.UserID > 0 {
				uid = strconv.FormatInt(in.UserID, 10)
			}
			return http.MethodGet, "/admin/jit/grants" + makeQuery(map[string]string{
				"status": in.Status, "user_id": uid, "permission": in.Permission,
			}), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_jit_grant",
		"Show one JIT grant record by ID",
		func(in mcpJITIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/jit/grants/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
}

func (s *Server) registerJITWriteMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_jit_settings",
		"Update global JIT privileged access policy settings",
		func(in mcpJITSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/jit/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_jit_eligibility",
		"Create or update a standing JIT eligibility for a user",
		func(in mcpJITEligIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/eligibilities", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_jit_eligibility",
		"Delete a standing JIT eligibility by ID",
		func(in mcpJITIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/jit/eligibilities/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "grant_jit_access",
		"Directly activate a temporary JIT privileged role with justification",
		func(in mcpJITGrantIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/grants", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "approve_jit_grant",
		"Approve a pending JIT request (self-approval forbidden)",
		func(in mcpJITIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/grants/" + strconv.FormatInt(in.ID, 10) + "/approve", map[string]string{"note": in.Note}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "deny_jit_grant",
		"Deny a pending JIT request",
		func(in mcpJITIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/grants/" + strconv.FormatInt(in.ID, 10) + "/deny", map[string]string{"note": in.Note}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_jit_grant",
		"Immediately revoke an active or pending JIT grant",
		func(in mcpJITIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/grants/" + strconv.FormatInt(in.ID, 10) + "/revoke", map[string]string{"note": in.Note}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_jit_sweep",
		"Expire all overdue active JIT grants immediately",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/jit/sweep", map[string]any{}, nil
		})
}
