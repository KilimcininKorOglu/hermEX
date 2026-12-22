package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpApprovalIDIn struct {
	ID int64 `json:"id"`
}

type mcpApprovalDecisionIn struct {
	ID   int64  `json:"id"`
	Note string `json:"note,omitempty"`
}

type mcpApprovalListIn struct {
	Status string `json:"status,omitempty"`
	Action string `json:"action,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type mcpApprovalSettingsIn struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	TTLHours        *int     `json:"ttl_hours,omitempty"`
	MinReasonLen    *int     `json:"min_reason_len,omitempty"`
	RequiredActions []string `json:"required_actions,omitempty"`
}

func (s *Server) registerApprovalMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAnyAdmin, false, "show_approval_settings",
		"Show global four-eyes dual-control approval policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/approvals/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_approval_settings",
		"Update global four-eyes dual-control approval policy settings",
		func(in mcpApprovalSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/approvals/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, false, "list_approvals",
		"List four-eyes approval requests visible to the caller",
		func(in mcpApprovalListIn) (string, string, any, error) {
			q := url.Values{}
			if st := strings.TrimSpace(in.Status); st != "" {
				q.Set("status", st)
			}
			if act := strings.TrimSpace(in.Action); act != "" {
				q.Set("action", act)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/approvals"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, false, "show_approval",
		"Show one four-eyes approval request by ID",
		func(in mcpApprovalIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/approvals/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, true, "approve_request",
		"Approve and immediately execute a pending four-eyes approval request",
		func(in mcpApprovalDecisionIn) (string, string, any, error) {
			return http.MethodPost, "/admin/approvals/" + strconv.FormatInt(in.ID, 10) + "/approve", map[string]string{"note": in.Note}, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, true, "deny_request",
		"Deny a pending four-eyes approval request",
		func(in mcpApprovalDecisionIn) (string, string, any, error) {
			return http.MethodPost, "/admin/approvals/" + strconv.FormatInt(in.ID, 10) + "/deny", map[string]string{"note": in.Note}, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, true, "cancel_approval",
		"Cancel a pending four-eyes approval request",
		func(in mcpApprovalDecisionIn) (string, string, any, error) {
			return http.MethodPost, "/admin/approvals/" + strconv.FormatInt(in.ID, 10) + "/cancel", map[string]string{"note": in.Note}, nil
		})
}
