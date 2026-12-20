package admin

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpListQuotaPoliciesIn struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
}

type mcpQuotaPolicyKeyIn struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
}

type mcpSetQuotaPolicyIn struct {
	ScopeType         string `json:"scope_type"`
	ScopeID           int64  `json:"scope_id"`
	Enabled           bool   `json:"enabled"`
	Thresholds        []int  `json:"thresholds"`
	CooldownHours     int    `json:"cooldown_hours,omitempty"`
	NotifyAdmin       bool   `json:"notify_admin,omitempty"`
	AdminThresholdPct int    `json:"admin_threshold_pct,omitempty"`
	AdminEmail        string `json:"admin_email,omitempty"`
}

type mcpListQuotaStatesIn struct {
	Domain       string `json:"domain,omitempty"`
	MinThreshold int    `json:"min_threshold,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type mcpResetQuotaStateIn struct {
	Email string `json:"email"`
}

func (s *Server) registerQuotaWarningMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "list_quota_warning_policies", "List org- or domain-level quota warning override policies",
		func(in mcpListQuotaPoliciesIn) (string, string, any, error) {
			q := url.Values{}
			if strings.TrimSpace(in.ScopeType) != "" {
				q.Set("scope_type", strings.TrimSpace(in.ScopeType))
			}
			if in.ScopeID > 0 {
				q.Set("scope_id", strconv.FormatInt(in.ScopeID, 10))
			}
			path := "/admin/quota-warnings/policies"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return "GET", path, nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "set_quota_warning_policy", "Create or update an org- or domain-level quota warning policy",
		func(in mcpSetQuotaPolicyIn) (string, string, any, error) {
			body := directory.QuotaWarningPolicy{
				ScopeType: in.ScopeType, ScopeID: in.ScopeID, Enabled: in.Enabled,
				Thresholds: in.Thresholds, CooldownHours: in.CooldownHours,
				NotifyAdmin: in.NotifyAdmin, AdminThresholdPct: in.AdminThresholdPct, AdminEmail: in.AdminEmail,
			}
			return "PUT", "/admin/quota-warnings/policies", body, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "delete_quota_warning_policy", "Delete an org- or domain-level quota warning policy",
		func(in mcpQuotaPolicyKeyIn) (string, string, any, error) {
			return "DELETE", "/admin/quota-warnings/policies/" + url.PathEscape(in.ScopeType) + "/" + strconv.FormatInt(in.ScopeID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "list_quota_warning_states", "List active mailbox quota warning states and summary stats",
		func(in mcpListQuotaStatesIn) (string, string, any, error) {
			q := url.Values{}
			if strings.TrimSpace(in.Domain) != "" {
				q.Set("domain", strings.TrimSpace(in.Domain))
			}
			if in.MinThreshold > 0 {
				q.Set("min_threshold", strconv.Itoa(in.MinThreshold))
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/quota-warnings/states"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return "GET", path, nil, nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "run_quota_warning_sweep", "Trigger an immediate cluster-wide quota warning scan",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			return s.runQuotaWarningSweepMCP()
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reset_quota_warning_state", "Clear stored quota warning escalation state for one mailbox",
		func(in mcpResetQuotaStateIn) (string, string, any, error) {
			return "POST", "/admin/quota-warnings/reset/" + url.PathEscape(strings.TrimSpace(in.Email)), nil, nil
		})
}

func (s *Server) runQuotaWarningSweepMCP() (*mcp.CallToolResult, error) {
	stats, err := s.runClusterQuotaWarningSweep(time.Now().UTC())
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(stats)
}
