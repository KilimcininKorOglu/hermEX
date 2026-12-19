package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpRunZAPIn struct {
	Action         string   `json:"action,omitempty" jsonschema:"quarantine (default), soft_delete, or move_to_junk"`
	DryRun         bool     `json:"dry_run,omitempty"`
	ScopeType      string   `json:"scope_type,omitempty" jsonschema:"all, org, domain, or mailbox"`
	ScopeDomainID  int64    `json:"scope_domain_id,omitempty"`
	ScopeOrgID     int64    `json:"scope_org_id,omitempty"`
	ScopeMailbox   string   `json:"scope_mailbox,omitempty"`
	MessageIDs     []string `json:"message_ids,omitempty"`
	Senders        []string `json:"senders,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	AttachmentSHA  []string `json:"attachment_sha256,omitempty"`
	MessageSHA256  []string `json:"message_sha256,omitempty"`
	UseClamAV      bool     `json:"use_clamav,omitempty"`
	LookbackHours  int      `json:"lookback_hours,omitempty"`
	IncludeDeleted bool     `json:"include_deleted,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	SourceReportID int64    `json:"source_report_id,omitempty"`
}

type mcpListZAPJobsIn struct {
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Offset int    `json:"offset,omitempty"`
}

type mcpRollbackZAPIn struct {
	JobID  int64 `json:"job_id"`
	ItemID int64 `json:"item_id,omitempty"`
}

type mcpSetZAPSettingsIn struct {
	Enabled             bool   `json:"enabled"`
	AutoClamAVEnabled   bool   `json:"auto_clamav_enabled"`
	DefaultAction       string `json:"default_action" jsonschema:"quarantine, soft_delete, or move_to_junk"`
	LookbackHours       int    `json:"lookback_hours" jsonschema:"hours between 1 and 720"`
	PollIntervalSeconds int    `json:"poll_interval_seconds" jsonschema:"seconds between 30 and 86400"`
}

type mcpTriggerZAPClamAVIn struct {
	LookbackHours int  `json:"lookback_hours,omitempty"`
	DryRun        bool `json:"dry_run,omitempty"`
}

func (s *Server) registerZAPMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierZAPWrite, true, "run_zap",
		"Run a Zero-Hour Auto Purge (ZAP) remediation or dry-run scan across scoped mailboxes",
		func(in mcpRunZAPIn) (string, string, any, error) {
			return http.MethodPost, "/admin/zap/jobs", in, nil
		})
	apiCallTool(s, srv, sess, tierZAPRead, false, "list_zap_jobs",
		"List Zero-Hour Auto Purge (ZAP) jobs visible in your RBAC scope",
		func(in mcpListZAPJobsIn) (string, string, any, error) {
			return http.MethodGet, "/admin/zap/jobs" + buildZAPJobsMCPQuery(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierZAPRead, false, "show_zap_job",
		"Show one Zero-Hour Auto Purge (ZAP) job summary and matched mailbox items",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/zap/jobs/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierZAPWrite, true, "rollback_zap_job",
		"Rollback a purged Zero-Hour Auto Purge (ZAP) job or one specific matched item",
		func(in mcpRollbackZAPIn) (string, string, any, error) {
			if in.JobID <= 0 {
				return "", "", nil, fmt.Errorf("job_id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/zap/jobs/%d/rollback", in.JobID), map[string]any{"item_id": in.ItemID}, nil
		})
	apiCallTool(s, srv, sess, tierZAPSystemRead, false, "show_zap_settings",
		"Show global Zero-Hour Auto Purge (ZAP) settings and last ClamAV signature version",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/zap/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_zap_settings",
		"Update global Zero-Hour Auto Purge (ZAP) and ClamAV signature-update sweep settings",
		func(in mcpSetZAPSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/zap/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "trigger_zap_clamav_scan",
		"Trigger an on-demand ClamAV post-delivery ZAP scan across all mailboxes",
		func(in mcpTriggerZAPClamAVIn) (string, string, any, error) {
			return http.MethodPost, "/admin/zap/clamav-scan", in, nil
		})
}

func buildZAPJobsMCPQuery(in mcpListZAPJobsIn) string {
	vals := url.Values{}
	if st := strings.TrimSpace(in.Status); st != "" {
		vals.Set("status", st)
	}
	if in.Limit > 0 {
		vals.Set("limit", strconv.Itoa(in.Limit))
	}
	if in.Offset > 0 {
		vals.Set("offset", strconv.Itoa(in.Offset))
	}
	enc := vals.Encode()
	if enc == "" {
		return ""
	}
	return "?" + enc
}
