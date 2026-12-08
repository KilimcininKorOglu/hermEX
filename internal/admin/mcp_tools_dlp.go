package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpDLPRuleCreateIn struct {
	Name           string                  `json:"name"`
	ScopeType      string                  `json:"scope_type,omitempty"`
	ScopeID        int64                   `json:"scope_id,omitempty"`
	Priority       int                     `json:"priority,omitempty"`
	Enabled        *bool                   `json:"enabled,omitempty"`
	Direction      string                  `json:"direction,omitempty"`
	StopProcessing bool                    `json:"stop_processing,omitempty"`
	Detectors      directory.DLPDetectors  `json:"detectors"`
	Exceptions     directory.DLPExceptions `json:"exceptions,omitzero"`
	Action         string                  `json:"action"`
	RejectReason   string                  `json:"reject_reason,omitempty"`
	PolicyTip      string                  `json:"policy_tip,omitempty"`
	AllowOverride  *bool                   `json:"allow_override,omitempty"`
	NotifyAdmins   bool                    `json:"notify_admins,omitempty"`
	NotifyEmails   []string                `json:"notify_emails,omitempty"`
	Moderators     []string                `json:"moderators,omitempty"`
	ExpireHours    int                     `json:"expire_hours,omitempty"`
}

type mcpDLPRuleUpdateIn struct {
	ID       int64          `json:"id"`
	Settings map[string]any `json:"settings"`
}

type mcpDLPTestIn struct {
	Sender     string   `json:"sender"`
	Recipients []string `json:"recipients"`
	Subject    string   `json:"subject,omitempty"`
	Body       string   `json:"body,omitempty"`
	Raw        string   `json:"raw,omitempty"`
}

type mcpDLPIncidentsListIn struct {
	Action string `json:"action,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type mcpDLPPurgeIn struct {
	Days int `json:"days"`
}

func (s *Server) registerDLPMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "list_dlp_rules",
		"List Data Loss Prevention (DLP) rules visible in caller scope",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dlp-rules", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_dlp_rule",
		"Show one DLP rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/dlp-rules/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierComplianceWrite, true, "create_dlp_rule",
		"Create a scoped Data Loss Prevention rule", s.mcpCreateDLPRule(sess))
	addMCPTool(srv, sess, tierComplianceWrite, true, "update_dlp_rule",
		"Update an existing DLP rule by ID", s.mcpUpdateDLPRule(sess))
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_dlp_rule",
		"Delete a DLP rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/dlp-rules/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "test_dlp",
		"Dry-run active DLP rules against sample sender, recipients, subject, body, or raw RFC 5322 MIME",
		func(in mcpDLPTestIn) (string, string, any, error) {
			if len(in.Recipients) == 0 {
				return "", "", nil, fmt.Errorf("at least one recipient is required")
			}
			return http.MethodPost, "/admin/dlp-rules/test", in, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "list_dlp_incidents",
		"List masked DLP incident audit records visible in caller scope",
		func(in mcpDLPIncidentsListIn) (string, string, any, error) {
			return http.MethodGet, buildDLPIncidentsQueryPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_dlp_incident",
		"Show one masked DLP incident record by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/dlp-incidents/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "purge_dlp_incidents",
		"Purge DLP incident audit records older than days (system admin)",
		func(in mcpDLPPurgeIn) (string, string, any, error) {
			if in.Days <= 0 {
				return "", "", nil, fmt.Errorf("days must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/dlp-incidents?days=%d", in.Days), nil, nil
		})
}

func buildDLPIncidentsQueryPath(in mcpDLPIncidentsListIn) string {
	q := url.Values{}
	if act := strings.TrimSpace(in.Action); act != "" {
		q.Set("action", act)
	}
	if in.Limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", in.Limit))
	}
	enc := q.Encode()
	if enc == "" {
		return "/admin/dlp-incidents"
	}
	return "/admin/dlp-incidents?" + enc
}

func (s *Server) mcpCreateDLPRule(sess mcpSession) func(context.Context, mcpDLPRuleCreateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpDLPRuleCreateIn) (*mcp.CallToolResult, error) {
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		allowOverride := true
		if in.AllowOverride != nil {
			allowOverride = *in.AllowOverride
		}
		rule := directory.DLPRule{
			Name:           in.Name,
			ScopeType:      in.ScopeType,
			ScopeID:        in.ScopeID,
			Priority:       in.Priority,
			Enabled:        enabled,
			Direction:      in.Direction,
			StopProcessing: in.StopProcessing,
			Detectors:      in.Detectors,
			Exceptions:     in.Exceptions,
			Action:         in.Action,
			RejectReason:   in.RejectReason,
			PolicyTip:      in.PolicyTip,
			AllowOverride:  allowOverride,
			NotifyAdmins:   in.NotifyAdmins,
			NotifyEmails:   in.NotifyEmails,
			Moderators:     in.Moderators,
			ExpireHours:    in.ExpireHours,
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPost, "/admin/dlp-rules", rule)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpUpdateDLPRule(sess mcpSession) func(context.Context, mcpDLPRuleUpdateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpDLPRuleUpdateIn) (*mcp.CallToolResult, error) {
		if in.ID <= 0 {
			return errResult("id is required"), nil
		}
		cur, found, err := s.dir.GetDLPRule(in.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			return errResult(fmt.Sprintf("dlp rule %d not found", in.ID)), nil
		}
		if err := mergeJSONInto(in.Settings, &cur); err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, fmt.Sprintf("/admin/dlp-rules/%d", in.ID), cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}
