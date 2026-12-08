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

type mcpJournalRuleCreateIn struct {
	Name            string `json:"name"`
	ScopeType       string `json:"scope_type,omitempty"`
	ScopeID         int64  `json:"scope_id,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	JournalEmail    string `json:"journal_email"`
	RecipientFilter string `json:"recipient_filter,omitempty"`
	JournalScope    string `json:"journal_scope,omitempty"`
}

type mcpJournalRuleUpdateIn struct {
	ID       int64          `json:"id"`
	Settings map[string]any `json:"settings"`
}

type mcpLitigationHoldCreateIn struct {
	TargetType  string `json:"target_type"`
	TargetID    int64  `json:"target_id,omitempty"`
	TargetLabel string `json:"target_label,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Reason      string `json:"reason,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
}

type mcpLitigationHoldUpdateIn struct {
	ID        int64   `json:"id"`
	Enabled   *bool   `json:"enabled,omitempty"`
	Reason    *string `json:"reason,omitempty"`
	ExpiresAt *int64  `json:"expires_at,omitempty"`
}

type mcpHeldItemsIn struct {
	Email string `json:"email"`
	Limit int    `json:"limit,omitempty"`
}

type mcpHoldCheckIn struct {
	Email string `json:"email"`
}

type mcpExportHeldItemIn struct {
	Email     string `json:"email"`
	MessageID int64  `json:"message_id"`
	Store     string `json:"store,omitempty" jsonschema:"primary or archive (default primary)"`
}

func (s *Server) registerComplianceMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerJournalMCPTools(srv, sess)
	s.registerLitigationHoldMCPTools(srv, sess)
}

func (s *Server) registerJournalMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "list_journal_rules",
		"List MS-XJRNL compliance journal rules visible in caller scope",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/journal-rules", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_journal_rule",
		"Show one compliance journal rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/journal-rules/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierComplianceWrite, true, "create_journal_rule",
		"Create an MS-XJRNL compliance journal rule", s.mcpCreateJournalRule(sess))
	addMCPTool(srv, sess, tierComplianceWrite, true, "update_journal_rule",
		"Update an existing compliance journal rule by ID", s.mcpUpdateJournalRule(sess))
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "delete_journal_rule",
		"Delete a compliance journal rule by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/journal-rules/%d", in.ID), nil, nil
		})
}

func (s *Server) registerLitigationHoldMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerLitigationHoldCRUDTools(srv, sess)
	s.registerEDiscoveryMCPTools(srv, sess)
	s.registerMultiMailboxEDiscoveryMCPTools(srv, sess)
}

func (s *Server) registerLitigationHoldCRUDTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierHoldRead, false, "list_litigation_holds",
		"List litigation holds visible in caller scope",
		func(in mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/litigation-holds", nil, nil
		})
	apiCallTool(s, srv, sess, tierHoldRead, false, "show_litigation_hold",
		"Show details of one litigation hold by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/litigation-holds/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierHoldWrite, true, "create_litigation_hold",
		"Create a litigation hold on a user, domain, or organization", s.mcpCreateLitigationHold(sess))
	apiCallTool(s, srv, sess, tierHoldWrite, true, "update_litigation_hold",
		"Update a litigation hold's enabled flag, reason, or expiration timestamp",
		func(in mcpLitigationHoldUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/litigation-holds/%d", in.ID), buildHoldUpdateBody(in), nil
		})
	apiCallTool(s, srv, sess, tierHoldWrite, true, "delete_litigation_hold",
		"Delete a litigation hold by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/litigation-holds/%d", in.ID), nil, nil
		})
}

func buildHoldUpdateBody(in mcpLitigationHoldUpdateIn) map[string]any {
	body := map[string]any{}
	if in.Enabled != nil {
		body["enabled"] = *in.Enabled
	}
	if in.Reason != nil {
		body["reason"] = *in.Reason
	}
	if in.ExpiresAt != nil {
		body["expires_at"] = *in.ExpiresAt
	}
	return body
}

func (s *Server) registerEDiscoveryMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierHoldRead, false, "check_litigation_hold",
		"Check whether a mailbox is currently protected by any active litigation hold",
		func(in mcpHoldCheckIn) (string, string, any, error) {
			email := strings.TrimSpace(in.Email)
			if email == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodGet, "/admin/litigation-holds/check?email=" + url.QueryEscape(email), nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "list_held_items",
		"List soft-deleted and purged-held eDiscovery items preserved in a mailbox",
		func(in mcpHeldItemsIn) (string, string, any, error) {
			email := strings.TrimSpace(in.Email)
			if email == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			path := fmt.Sprintf("/admin/ediscovery/%s/items", url.PathEscape(email))
			if in.Limit > 0 {
				path += fmt.Sprintf("?limit=%d", in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDiscovery, false, "export_held_item",
		"Export the raw RFC 5322 message (.eml) of a held item for eDiscovery",
		func(in mcpExportHeldItemIn) (string, string, any, error) {
			email := strings.TrimSpace(in.Email)
			if email == "" || in.MessageID <= 0 {
				return "", "", nil, fmt.Errorf("email and positive message_id are required")
			}
			path := fmt.Sprintf("/admin/ediscovery/%s/items/%d/export", url.PathEscape(email), in.MessageID)
			if store := strings.TrimSpace(in.Store); store != "" {
				path += "?store=" + url.QueryEscape(store)
			}
			return http.MethodGet, path, nil, nil
		})
}

func (s *Server) mcpCreateJournalRule(sess mcpSession) func(context.Context, mcpJournalRuleCreateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpJournalRuleCreateIn) (*mcp.CallToolResult, error) {
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		rule := directory.JournalRule{
			Name:            in.Name,
			ScopeType:       in.ScopeType,
			ScopeID:         in.ScopeID,
			Enabled:         enabled,
			JournalEmail:    in.JournalEmail,
			RecipientFilter: in.RecipientFilter,
			JournalScope:    in.JournalScope,
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPost, "/admin/journal-rules", rule)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpUpdateJournalRule(sess mcpSession) func(context.Context, mcpJournalRuleUpdateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpJournalRuleUpdateIn) (*mcp.CallToolResult, error) {
		if in.ID <= 0 {
			return errResult("id is required"), nil
		}
		cur, found, err := s.dir.GetJournalRule(in.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			return errResult(fmt.Sprintf("journal rule %d not found", in.ID)), nil
		}
		if err := mergeJSONInto(in.Settings, &cur); err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, fmt.Sprintf("/admin/journal-rules/%d", in.ID), cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpCreateLitigationHold(sess mcpSession) func(context.Context, mcpLitigationHoldCreateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpLitigationHoldCreateIn) (*mcp.CallToolResult, error) {
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		hold := directory.LitigationHold{
			TargetType:  in.TargetType,
			TargetID:    in.TargetID,
			TargetLabel: in.TargetLabel,
			Enabled:     enabled,
			Reason:      in.Reason,
			ExpiresAt:   in.ExpiresAt,
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPost, "/admin/litigation-holds", hold)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}
