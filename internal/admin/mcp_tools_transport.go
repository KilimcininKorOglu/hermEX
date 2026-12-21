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

type mcpTransportRuleCreateIn struct {
	Name           string                            `json:"name"`
	ScopeType      string                            `json:"scope_type,omitempty"`
	ScopeID        int64                             `json:"scope_id,omitempty"`
	Priority       int                               `json:"priority,omitempty"`
	Enabled        *bool                             `json:"enabled,omitempty"`
	Direction      string                            `json:"direction,omitempty"`
	StopProcessing bool                              `json:"stop_processing,omitempty"`
	Conditions     directory.TransportRuleConditions `json:"conditions,omitzero"`
	Exceptions     directory.TransportRuleConditions `json:"exceptions,omitzero"`
	Actions        directory.TransportRuleActions    `json:"actions"`
}

type mcpTransportRuleUpdateIn struct {
	ID       int64          `json:"id"`
	Settings map[string]any `json:"settings"`
}

type mcpModerationListIn struct {
	Status string `json:"status,omitempty"`
}

type mcpModerationDecisionIn struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason,omitempty"`
}

type mcpModerationSettingsIn struct {
	DefaultExpireHours int `json:"default_expire_hours"`
}

func (s *Server) registerTransportMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerTransportRuleMCPTools(srv, sess)
	s.registerModerationMCPTools(srv, sess)
}

func (s *Server) registerTransportRuleMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "list_transport_rules",
		"List transport rules visible in caller scope",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/transport-rules", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_transport_rule",
		"Show details of one transport rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/transport-rules/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierComplianceWrite, true, "create_transport_rule",
		"Create a new global, organization, or domain transport rule (supports block, drop, redirect, bcc, add_headers, disclaimer, set_mt_priority, apply_irm_template, and moderate actions)", s.mcpCreateTransportRule(sess))
	addMCPTool(srv, sess, tierComplianceWrite, true, "update_transport_rule",
		"Update an existing transport rule by ID including actions.disclaimer (partial JSON fields supported)", s.mcpUpdateTransportRule(sess))
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_transport_rule",
		"Delete a transport rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/transport-rules/%d", in.ID), nil, nil
		})
}

func (s *Server) registerModerationMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "list_moderation",
		"List moderation queue entries scoped to caller",
		func(in mcpModerationListIn) (string, string, any, error) {
			path := "/admin/moderation"
			if st := strings.TrimSpace(in.Status); st != "" {
				path += "?status=" + url.QueryEscape(st)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_moderation",
		"Show metadata and raw preview of one moderated message",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/moderation/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "approve_moderation",
		"Approve a pending moderated message and release it for delivery",
		func(in mcpModerationDecisionIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/moderation/%d/approve", in.ID), map[string]string{"reason": in.Reason}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "reject_moderation",
		"Reject a pending moderated message and notify sender with 5.7.1 DSN",
		func(in mcpModerationDecisionIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/moderation/%d/reject", in.ID), map[string]string{"reason": in.Reason}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "show_moderation_settings",
		"Show default moderation queue expiration timeout settings",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/moderation/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "set_moderation_settings",
		"Update default moderation queue expiration hours (0 = unlimited)",
		func(in mcpModerationSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/moderation/settings", directory.ModerationSettings{DefaultExpireHours: in.DefaultExpireHours}, nil
		})
}

func (s *Server) mcpCreateTransportRule(sess mcpSession) func(context.Context, mcpTransportRuleCreateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpTransportRuleCreateIn) (*mcp.CallToolResult, error) {
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		rule := directory.TransportRule{
			Name:           in.Name,
			ScopeType:      in.ScopeType,
			ScopeID:        in.ScopeID,
			Priority:       in.Priority,
			Enabled:        enabled,
			Direction:      in.Direction,
			StopProcessing: in.StopProcessing,
			Conditions:     in.Conditions,
			Exceptions:     in.Exceptions,
			Actions:        in.Actions,
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPost, "/admin/transport-rules", rule)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpUpdateTransportRule(sess mcpSession) func(context.Context, mcpTransportRuleUpdateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpTransportRuleUpdateIn) (*mcp.CallToolResult, error) {
		if in.ID <= 0 {
			return errResult("id is required"), nil
		}
		cur, found, err := s.dir.GetTransportRule(in.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			return errResult(fmt.Sprintf("transport rule %d not found", in.ID)), nil
		}
		if err := mergeJSONInto(in.Settings, &cur); err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, fmt.Sprintf("/admin/transport-rules/%d", in.ID), cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func apiStatusResult(status int, resp []byte) *mcp.CallToolResult {
	out := strings.TrimSpace(string(resp))
	if status >= 400 {
		if out == "" {
			out = fmt.Sprintf("HTTP %d", status)
		}
		return errResult(fmt.Sprintf("HTTP %d: %s", status, out))
	}
	if out == "" {
		out = fmt.Sprintf("HTTP %d OK", status)
	}
	return textResult(out)
}
