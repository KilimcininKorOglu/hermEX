package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpListAuditIn struct {
	Source        string `json:"source,omitempty" jsonschema:"admin_ui, admin_api, mcp, cli, webmail, ews, imap, dav, mapi, activesync, mta"`
	Category      string `json:"category,omitempty" jsonschema:"auth, user, domain, org, role, token, mailbox, compliance, audit, system"`
	Action        string `json:"action,omitempty"`
	Outcome       string `json:"outcome,omitempty" jsonschema:"success, denied, or failure"`
	Actor         string `json:"actor,omitempty"`
	Target        string `json:"target,omitempty"`
	TokenID       int64  `json:"token_id,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	CorrelationID string `json:"correlation_id,omitempty"`
	IP            string `json:"ip,omitempty"`
	From          string `json:"from,omitempty" jsonschema:"YYYY-MM-DD, RFC3339, or Unix seconds"`
	To            string `json:"to,omitempty" jsonschema:"YYYY-MM-DD, RFC3339, or Unix seconds"`
	Query         string `json:"q,omitempty"`
	Limit         int    `json:"limit,omitempty"`
	Offset        int    `json:"offset,omitempty"`
}

type mcpExportAuditIn struct {
	mcpListAuditIn
	Format string `json:"format,omitempty" jsonschema:"json, ndjson, csv, cef, or leef (default json)"`
}

type mcpSetAuditRetentionIn struct {
	RetentionDays int `json:"retention_days" jsonschema:"days >= 0 (0 disables automatic pruning)"`
}

func (s *Server) registerAuditMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAuditRead, false, "list_audit_events",
		"Search and filter correlated audit trail events within your RBAC scope",
		func(in mcpListAuditIn) (string, string, any, error) {
			return http.MethodGet, "/admin/audit" + buildAuditMCPQuery(in, ""), nil, nil
		})
	apiCallTool(s, srv, sess, tierAuditRead, false, "show_audit_event",
		"Show one audit event by ID including details_json and SHA-256 chain hashes",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/audit/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierAuditRead, false, "export_audit_events",
		"Export scoped audit events as json, ndjson, RFC 4180 csv, cef, or leef",
		func(in mcpExportAuditIn) (string, string, any, error) {
			fmtName := firstNonEmptyStr(strings.TrimSpace(in.Format), "json")
			return http.MethodGet, "/admin/audit/export" + buildAuditMCPQuery(in.mcpListAuditIn, fmtName), nil, nil
		})
	apiCallTool(s, srv, sess, tierAuditVerify, false, "verify_audit_chain",
		"Verify the SHA-256 hash chain integrity of the audit trail",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/audit/verify", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_audit_retention",
		"Configure audit trail retention window in days (0 disables automatic pruning)",
		func(in mcpSetAuditRetentionIn) (string, string, any, error) {
			return http.MethodPut, "/admin/audit/settings", map[string]int{"retention_days": in.RetentionDays}, nil
		})
}

func buildAuditMCPQuery(in mcpListAuditIn, format string) string {
	vals := url.Values{}
	addAuditQueryStr(vals, "source", in.Source)
	addAuditQueryStr(vals, "category", in.Category)
	addAuditQueryStr(vals, "action", in.Action)
	addAuditQueryStr(vals, "outcome", in.Outcome)
	addAuditQueryStr(vals, "actor", in.Actor)
	addAuditQueryStr(vals, "target", in.Target)
	addAuditQueryStr(vals, "session_id", in.SessionID)
	addAuditQueryStr(vals, "correlation_id", in.CorrelationID)
	addAuditQueryStr(vals, "ip", in.IP)
	addAuditQueryStr(vals, "from", in.From)
	addAuditQueryStr(vals, "to", in.To)
	addAuditQueryStr(vals, "q", in.Query)
	addAuditQueryStr(vals, "format", format)
	if in.TokenID > 0 {
		vals.Set("token_id", strconv.FormatInt(in.TokenID, 10))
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

func addAuditQueryStr(vals url.Values, k, v string) {
	if trimmed := strings.TrimSpace(v); trimmed != "" {
		vals.Set(k, trimmed)
	}
}

func shouldAuditDirectMCP(name string, isWrite bool) bool {
	if isWrite {
		return true
	}
	return strings.HasPrefix(name, "export_") || name == "check_mailbox" || name == "backup_mail" || name == "move_mail"
}

func (s *Server) recordDirectMCPToolAudit(sess mcpSession, name string, in any, res *mcp.CallToolResult, callErr error) {
	if s == nil || s.dir == nil {
		return
	}
	outcome := directory.AuditOutcomeSuccess
	if callErr != nil || (res != nil && res.IsError) {
		outcome = directory.AuditOutcomeFailure
	}
	target, details := extractMCPInputMeta(in)
	ev := directory.AuditEvent{
		Source:        directory.AuditSourceMCP,
		Category:      categoryForAction(name),
		Action:        "mcp." + name,
		Outcome:       outcome,
		Actor:         sess.auth.Username,
		ActorUserID:   sess.auth.UserID,
		ActorType:     directory.AuditActorAdmin,
		AuthMethod:    "mcp_token",
		AuthTokenID:   sess.auth.TokenID,
		AuthTokenName: sess.auth.TokenName,
		SessionID:     fmt.Sprintf("mcp:%d", sess.auth.TokenID),
		CorrelationID: sess.correlationID,
		RemoteIP:      sess.remoteIP,
		TargetType:    "mcp_tool",
		Target:        target,
		DetailsJSON:   details,
	}
	s.persistAuditEvent(nil, ev)
}

func extractMCPInputMeta(in any) (target, detailsJSON string) {
	b, err := json.Marshal(in)
	if err != nil {
		return "", "{}"
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return "", "{}"
	}
	keys := []string{"email", "domain", "target", "listname", "user"}
	for idx := range keys {
		if str, ok := m[keys[idx]].(string); ok && strings.TrimSpace(str) != "" {
			target = strings.TrimSpace(str)
			break
		}
	}
	return target, encodeSanitizedDetails(m)
}
