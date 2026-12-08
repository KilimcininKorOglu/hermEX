package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpRetentionTagCreateIn struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	TagType       string `json:"tag_type" jsonschema:"All, Personal, Category, Inbox, SentItems, DeletedItems, Drafts, JunkEmail, Archive, etc."`
	CategoryName  string `json:"category_name,omitempty"`
	RetentionDays int    `json:"retention_days"`
	Action        string `json:"action" jsonschema:"None, MoveToDeletedItems, DeleteAndAllowRecovery, PermanentlyDelete, MarkAsPastRetentionLimit, or MoveToArchive"`
	IsVisible     *bool  `json:"is_visible,omitempty"`
}

type mcpRetentionTagUpdateIn struct {
	ID       int64          `json:"id"`
	Settings map[string]any `json:"settings"`
}

type mcpRetentionPolicyCreateIn struct {
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	TagIDs      []int64 `json:"tag_ids"`
}

type mcpRetentionPolicyUpdateIn struct {
	ID       int64          `json:"id"`
	Settings map[string]any `json:"settings"`
}

type mcpDomainRetentionIn struct {
	Domain            string `json:"domain" jsonschema:"domain name or numeric ID"`
	RetentionPolicyID *int64 `json:"retention_policy_id,omitempty" jsonschema:"policy ID or 0/null to clear"`
}

type mcpUserRetentionIn struct {
	Email             string `json:"email"`
	RetentionPolicyID *int64 `json:"retention_policy_id,omitempty" jsonschema:"policy ID or 0/null to inherit domain default"`
	RetentionHold     bool   `json:"retention_hold"`
	HoldComment       string `json:"retention_hold_comment,omitempty"`
}

type mcpMRMSettingsIn struct {
	Enabled         *bool `json:"enabled,omitempty"`
	IntervalMinutes *int  `json:"interval_minutes,omitempty"`
	BatchSize       *int  `json:"batch_size,omitempty"`
	DryRun          *bool `json:"dry_run,omitempty"`
}

type mcpMRMRunIn struct {
	DryRun *bool `json:"dry_run,omitempty"`
}

type mcpMRMRunsIn struct {
	Limit int `json:"limit,omitempty"`
}

type mcpEmailIn struct {
	Email string `json:"email"`
}

type mcpArchiveEnableIn struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name,omitempty"`
	QuotaKB     *int64 `json:"quota_kb,omitempty"`
}

type mcpArchiveUpdateIn struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name,omitempty"`
	QuotaKB     *int64 `json:"quota_kb,omitempty"`
}

func (s *Server) registerMRMMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerMRMTagMCPTools(srv, sess)
	s.registerMRMPolicyAndRunMCPTools(srv, sess)
	s.registerUserArchiveAndRetentionMCPTools(srv, sess)
}

func (s *Server) registerMRMTagMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "list_retention_tags",
		"List all Exchange MRM retention tags",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mrm/tags", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "create_retention_tag",
		"Create an Exchange MRM retention or archive tag",
		func(in mcpRetentionTagCreateIn) (string, string, any, error) {
			vis := true
			if in.IsVisible != nil {
				vis = *in.IsVisible
			}
			body := directory.RetentionTag{
				Name:          in.Name,
				Description:   in.Description,
				TagType:       in.TagType,
				CategoryName:  in.CategoryName,
				RetentionDays: in.RetentionDays,
				Action:        in.Action,
				IsVisible:     vis,
			}
			return http.MethodPost, "/admin/mrm/tags", body, nil
		})
	addMCPTool(srv, sess, tierComplianceSystemWrite, true, "update_retention_tag",
		"Update an existing retention tag by ID", s.mcpUpdateRetentionTag(sess))
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "delete_retention_tag",
		"Delete a retention tag by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/mrm/tags/%d", in.ID), nil, nil
		})
}

func (s *Server) registerMRMPolicyAndRunMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "list_retention_policies",
		"List MRM retention policies",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mrm/policies", nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "show_retention_policy",
		"Show one MRM retention policy and its assigned tags",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/mrm/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "create_retention_policy",
		"Create an MRM retention policy from tag IDs",
		func(in mcpRetentionPolicyCreateIn) (string, string, any, error) {
			body := directory.RetentionPolicy{
				Name:        in.Name,
				Description: in.Description,
				TagIDs:      in.TagIDs,
			}
			return http.MethodPost, "/admin/mrm/policies", body, nil
		})
	addMCPTool(srv, sess, tierComplianceSystemWrite, true, "update_retention_policy",
		"Update an MRM retention policy by ID", s.mcpUpdateRetentionPolicy(sess))
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "delete_retention_policy",
		"Delete an MRM retention policy by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/mrm/policies/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "set_domain_retention_policy",
		"Assign or clear the default MRM retention policy for a domain",
		func(in mcpDomainRetentionIn) (string, string, any, error) {
			domID, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodPut, fmt.Sprintf("/admin/domains/%s/retention-policy", domID), map[string]any{
				"retention_policy_id": in.RetentionPolicyID,
			}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "show_mrm_settings",
		"Show live Managed Folder Assistant settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mrm/settings", nil, nil
		})
	addMCPTool(srv, sess, tierComplianceSystemWrite, true, "set_mrm_settings",
		"Update live Managed Folder Assistant settings", s.mcpSetMRMSettings(sess))
	apiCallTool(s, srv, sess, tierComplianceSystemWrite, true, "run_mrm",
		"Trigger a manual Managed Folder Assistant pass immediately",
		func(in mcpMRMRunIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mrm/run", map[string]any{"dry_run": in.DryRun}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceSystemRead, false, "list_mrm_runs",
		"List recent Managed Folder Assistant runs",
		func(in mcpMRMRunsIn) (string, string, any, error) {
			path := "/admin/mrm/runs"
			if in.Limit > 0 {
				path = fmt.Sprintf("/admin/mrm/runs?limit=%d", in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
}

func (s *Server) registerUserArchiveAndRetentionMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_user_retention",
		"Show a user's assigned/effective MRM retention policy and hold status",
		func(in mcpEmailIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/users/%s/retention", pathEscape(in.Email)), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "set_user_retention",
		"Set or clear a user's MRM retention policy override and Retention Hold",
		func(in mcpUserRetentionIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/retention", pathEscape(in.Email)), map[string]any{
				"retention_policy_id":    in.RetentionPolicyID,
				"retention_hold":         in.RetentionHold,
				"retention_hold_comment": in.HoldComment,
			}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceRead, false, "show_user_archive",
		"Show a user's In-Place Online Archive status, GUID, and usage",
		func(in mcpEmailIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodGet, fmt.Sprintf("/admin/users/%s/archive", pathEscape(in.Email)), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "enable_user_archive",
		"Enable and provision an In-Place Online Archive mailbox for a user",
		func(in mcpArchiveEnableIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/users/%s/archive/enable", pathEscape(in.Email)), map[string]any{
				"display_name": in.DisplayName,
				"quota_kb":     in.QuotaKB,
			}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "disable_user_archive",
		"Soft-disable a user's Online Archive while keeping its store intact",
		func(in mcpEmailIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodPost, fmt.Sprintf("/admin/users/%s/archive/disable", pathEscape(in.Email)), nil, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "update_user_archive",
		"Update a user's Online Archive display name or quota",
		func(in mcpArchiveUpdateIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodPut, fmt.Sprintf("/admin/users/%s/archive", pathEscape(in.Email)), map[string]any{
				"display_name": in.DisplayName,
				"quota_kb":     in.QuotaKB,
			}, nil
		})
	apiCallTool(s, srv, sess, tierComplianceWrite, true, "purge_user_archive",
		"Permanently purge a user's Online Archive store (blocked under Litigation Hold)",
		func(in mcpEmailIn) (string, string, any, error) {
			if strings.TrimSpace(in.Email) == "" {
				return "", "", nil, fmt.Errorf("email is required")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/users/%s/archive/purge", pathEscape(in.Email)), nil, nil
		})
}

func (s *Server) mcpUpdateRetentionTag(sess mcpSession) func(context.Context, mcpRetentionTagUpdateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpRetentionTagUpdateIn) (*mcp.CallToolResult, error) {
		if in.ID <= 0 {
			return errResult("id is required"), nil
		}
		cur, found, err := s.dir.GetRetentionTag(in.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			return errResult(fmt.Sprintf("retention tag %d not found", in.ID)), nil
		}
		if err := mergeJSONInto(in.Settings, &cur); err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, fmt.Sprintf("/admin/mrm/tags/%d", in.ID), cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpUpdateRetentionPolicy(sess mcpSession) func(context.Context, mcpRetentionPolicyUpdateIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpRetentionPolicyUpdateIn) (*mcp.CallToolResult, error) {
		if in.ID <= 0 {
			return errResult("id is required"), nil
		}
		cur, found, err := s.dir.GetRetentionPolicy(in.ID)
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			return errResult(fmt.Sprintf("retention policy %d not found", in.ID)), nil
		}
		if err := mergeJSONInto(in.Settings, &cur); err != nil {
			return errResult(err.Error()), nil
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, fmt.Sprintf("/admin/mrm/policies/%d", in.ID), cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}

func (s *Server) mcpSetMRMSettings(sess mcpSession) func(context.Context, mcpMRMSettingsIn) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, in mcpMRMSettingsIn) (*mcp.CallToolResult, error) {
		cur, found, err := s.dir.GetMRMSettings()
		if err != nil {
			return errResult(err.Error()), nil
		}
		if !found {
			cur = directory.MRMSettings{
				Enabled:         true,
				IntervalMinutes: directory.DefaultMRMIntervalMinutes,
				BatchSize:       directory.DefaultMRMBatchSize,
			}
		}
		if in.Enabled != nil {
			cur.Enabled = *in.Enabled
		}
		if in.IntervalMinutes != nil {
			cur.IntervalMinutes = *in.IntervalMinutes
		}
		if in.BatchSize != nil {
			cur.BatchSize = *in.BatchSize
		}
		if in.DryRun != nil {
			cur.DryRun = *in.DryRun
		}
		status, resp, err := s.callAPI(ctx, sess, http.MethodPut, "/admin/mrm/settings", cur)
		if err != nil {
			return errResult(err.Error()), nil
		}
		return apiStatusResult(status, resp), nil
	}
}
