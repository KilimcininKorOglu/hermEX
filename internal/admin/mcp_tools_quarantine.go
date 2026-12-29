package admin

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDownloadQuarantineIn struct {
	ID       int64  `json:"id"`
	Format   string `json:"format,omitempty" jsonschema:"zip (default, password-protected) or eml"`
	Password string `json:"password,omitempty" jsonschema:"password for zip format (6..128 chars)"`
}

type mcpDenyAVReqIn struct {
	ID     int64  `json:"id"`
	Reason string `json:"reason,omitempty"`
}

type mcpAVSettingsIn struct {
	RetainDays               int    `json:"retain_days"`
	UserAVPolicy             string `json:"user_av_policy" jsonschema:"request_release or admin_only"`
	PhishingReportingMailbox string `json:"phishing_reporting_mailbox,omitempty"`
	PhishingARFEnabled       bool   `json:"phishing_arf_enabled"`
}

type mcpDomainAVPolicyIn struct {
	Domain       string `json:"domain"`
	AVUserPolicy string `json:"av_user_policy" jsonschema:"empty to inherit, request_release, or admin_only"`
}

type mcpArchivePolicyIn struct {
	Enabled               bool   `json:"enabled"`
	EncryptedAction       string `json:"encrypted_action" jsonschema:"allow, warn, quarantine, or reject"`
	BombAction            string `json:"bomb_action" jsonschema:"allow, warn, quarantine, or reject"`
	MaxRatio              int    `json:"max_ratio"`
	MaxUncompressedBytes  int64  `json:"max_uncompressed_bytes"`
	MaxEntries            int    `json:"max_entries"`
	MaxDepth              int    `json:"max_depth"`
	ExemptOfficeEncrypted bool   `json:"exempt_office_encrypted"`
}

type mcpDomainArchivePolicyIn struct {
	Domain                string `json:"domain"`
	Enabled               bool   `json:"enabled"`
	EncryptedAction       string `json:"encrypted_action" jsonschema:"allow, warn, quarantine, or reject"`
	BombAction            string `json:"bomb_action" jsonschema:"allow, warn, quarantine, or reject"`
	MaxRatio              int    `json:"max_ratio"`
	MaxUncompressedBytes  int64  `json:"max_uncompressed_bytes"`
	MaxEntries            int    `json:"max_entries"`
	MaxDepth              int    `json:"max_depth"`
	ExemptOfficeEncrypted bool   `json:"exempt_office_encrypted"`
}

type mcpDomainOnlyIn struct {
	Domain string `json:"domain"`
}

type mcpListPhishingIn struct {
	Status string `json:"status,omitempty"`
	Type   string `json:"type,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type mcpDecidePhishingIn struct {
	ID           int64  `json:"id"`
	Status       string `json:"status" jsonschema:"confirmed_phishing, confirmed_spam, false_positive, dismissed, or open"`
	Note         string `json:"note,omitempty"`
	BlockSender  bool   `json:"block_sender,omitempty"`
	RetrainBayes bool   `json:"retrain_bayes,omitempty"`
	TriggerZAP   bool   `json:"trigger_zap,omitempty" jsonschema:"run post-delivery ZAP remediation using report criteria"`
	ZAPAction    string `json:"zap_action,omitempty" jsonschema:"quarantine (default), soft_delete, or move_to_junk"`
	ZAPScope     string `json:"zap_scope,omitempty" jsonschema:"domain (default) or all"`
}

func pathFmt(format string, id int64) string {
	return fmt.Sprintf(format, id)
}

func buildAVQuarantineQuery(status string, reqOnly bool, limit int) string {
	q := url.Values{}
	if s := strings.TrimSpace(status); s != "" {
		q.Set("status", s)
	}
	if reqOnly {
		q.Set("requests", "1")
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if enc := q.Encode(); enc != "" {
		return "?" + enc
	}
	return ""
}

func (s *Server) registerExtendedQuarantineTools(srv *mcp.Server, sess mcpSession) {
	s.registerAVQuarantineActionTools(srv, sess)
	s.registerAVQuarantineSettingsTools(srv, sess)
	s.registerPhishingReportTools(srv, sess)
}

func (s *Server) registerAVQuarantineActionTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, false, "show_av_quarantine",
		"Inspect metadata, headers, attachments, and safe plain-text preview of an AV quarantine item",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, pathFmt("/admin/av-quarantine/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierQuarantineSystemWrite, false, "download_av_quarantine",
		"Download an AV quarantine raw payload as password-protected ZIP (default) or raw EML in base64",
		func(ctx context.Context, in mcpDownloadQuarantineIn) (*mcp.CallToolResult, error) {
			return s.mcpBinaryDownload(ctx, sess,
				fmt.Sprintf("/admin/av-quarantine/%d/download", in.ID), in.Format, in.Password)
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "delete_av_quarantine",
		"Permanently delete an AV quarantine item and its stored payload",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, pathFmt("/admin/av-quarantine/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "deny_av_quarantine_request",
		"Deny an end-user release request for an AV quarantine item",
		func(in mcpDenyAVReqIn) (string, string, any, error) {
			return http.MethodPost, pathFmt("/admin/av-quarantine/%d/deny-request", in.ID),
				map[string]string{"reason": in.Reason}, nil
		})
}

func (s *Server) registerAVQuarantineSettingsTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQuarantineSystemRead, false, "show_av_quarantine_settings",
		"Show AV quarantine retention, end-user portal policy, and phishing reporting settings",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/av-quarantine/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_av_quarantine_settings",
		"Update AV quarantine retention days, default user policy, and phishing reporting settings",
		func(in mcpAVSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/av-quarantine/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_av_policy",
		"Set per-domain end-user AV quarantine visibility policy (inherit, request_release, or admin_only)",
		func(in mcpDomainAVPolicyIn) (string, string, any, error) {
			idStr, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodPut, "/admin/domains/" + pathEscape(idStr) + "/av-policy",
				map[string]string{"av_user_policy": in.AVUserPolicy}, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemRead, false, "show_archive_policy",
		"Show global password-protected archive and zip-bomb policy settings",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/av-quarantine/archive-policy", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_archive_policy",
		"Update global password-protected archive and zip-bomb policy settings",
		func(in mcpArchivePolicyIn) (string, string, any, error) {
			return http.MethodPut, "/admin/av-quarantine/archive-policy", in, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemRead, false, "show_domain_archive_policy",
		"Show per-domain archive policy override and effective settings",
		func(in mcpDomainOnlyIn) (string, string, any, error) {
			idStr, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodGet, "/admin/domains/" + pathEscape(idStr) + "/archive-policy", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_domain_archive_policy",
		"Set a custom password-protected archive and zip-bomb policy override for one domain",
		func(in mcpDomainArchivePolicyIn) (string, string, any, error) {
			idStr, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			body := mcpArchivePolicyIn{
				Enabled: in.Enabled, EncryptedAction: in.EncryptedAction, BombAction: in.BombAction,
				MaxRatio: in.MaxRatio, MaxUncompressedBytes: in.MaxUncompressedBytes,
				MaxEntries: in.MaxEntries, MaxDepth: in.MaxDepth, ExemptOfficeEncrypted: in.ExemptOfficeEncrypted,
			}
			return http.MethodPut, "/admin/domains/" + pathEscape(idStr) + "/archive-policy", body, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "reset_domain_archive_policy",
		"Remove a domain archive policy override so it inherits global defaults",
		func(in mcpDomainOnlyIn) (string, string, any, error) {
			idStr, err := s.resolveDomainID(in.Domain)
			if err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, "/admin/domains/" + pathEscape(idStr) + "/archive-policy", nil, nil
		})
}

func (s *Server) registerPhishingReportTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQuarantineRead, false, "list_phishing_reports",
		"List user-submitted phishing, spam, and not-spam reports",
		func(in mcpListPhishingIn) (string, string, any, error) {
			q := url.Values{}
			if s := strings.TrimSpace(in.Status); s != "" {
				q.Set("status", s)
			}
			if tp := strings.TrimSpace(in.Type); tp != "" {
				q.Set("type", tp)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			suffix := ""
			if enc := q.Encode(); enc != "" {
				suffix = "?" + enc
			}
			return http.MethodGet, "/admin/phishing-reports" + suffix, nil, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, false, "show_phishing_report",
		"Inspect metadata, headers, and safe plain-text preview for one phishing report",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, pathFmt("/admin/phishing-reports/%d", in.ID), nil, nil
		})
	addMCPTool(srv, sess, tierQuarantineSystemWrite, false, "download_phishing_report",
		"Download reported message evidence as password-protected ZIP (default) or raw EML in base64",
		func(ctx context.Context, in mcpDownloadQuarantineIn) (*mcp.CallToolResult, error) {
			return s.mcpBinaryDownload(ctx, sess,
				fmt.Sprintf("/admin/phishing-reports/%d/download", in.ID), in.Format, in.Password)
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "decide_phishing_report",
		"Record security triage decision and optional global sender block or Bayes retrain",
		func(in mcpDecidePhishingIn) (string, string, any, error) {
			return http.MethodPost, pathFmt("/admin/phishing-reports/%d/decide", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "delete_phishing_report",
		"Delete one phishing or abuse report from the review queue",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, pathFmt("/admin/phishing-reports/%d", in.ID), nil, nil
		})
}

func (s *Server) mcpBinaryDownload(ctx context.Context, sess mcpSession, basePath, format, password string) (*mcp.CallToolResult, error) {
	q := url.Values{}
	fmtClean := strings.ToLower(strings.TrimSpace(format))
	if fmtClean == "" {
		fmtClean = "zip"
	}
	q.Set("format", fmtClean)
	if password != "" {
		q.Set("password", password)
	}
	code, body, err := s.callAPI(ctx, sess, http.MethodGet, basePath+"?"+q.Encode(), nil)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if code >= 400 {
		return errResult(strings.TrimSpace(string(body))), nil
	}
	return jsonResult(map[string]any{
		"format":      fmtClean,
		"size_bytes":  len(body),
		"content_b64": base64.StdEncoding.EncodeToString(body),
	})
}
