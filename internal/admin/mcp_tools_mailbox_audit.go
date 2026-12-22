package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSearchMailboxAuditIn struct {
	Mailbox   string `json:"mailbox,omitempty"`
	Actor     string `json:"actor,omitempty"`
	ActorType string `json:"actor_type,omitempty"`
	Action    string `json:"action,omitempty"`
	Source    string `json:"source,omitempty"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Query     string `json:"q,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

type mcpMailboxAuditSettingsIn struct {
	Enabled        *bool `json:"enabled,omitempty"`
	DelegateRead   *bool `json:"delegate_read,omitempty"`
	DelegateMove   *bool `json:"delegate_move,omitempty"`
	DelegateDelete *bool `json:"delegate_delete,omitempty"`
	DelegateExport *bool `json:"delegate_export,omitempty"`
	DelegateSend   *bool `json:"delegate_send,omitempty"`
	AdminAccess    *bool `json:"admin_access,omitempty"`
	OwnerAccess    *bool `json:"owner_access,omitempty"`
	OwnerRead      *bool `json:"owner_read,omitempty"`
	OwnerMove      *bool `json:"owner_move,omitempty"`
	OwnerDelete    *bool `json:"owner_delete,omitempty"`
	OwnerExport    *bool `json:"owner_export,omitempty"`
}

func (s *Server) registerMailboxAuditMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAuditRead, false, "search_mailbox_audit",
		"Search mailbox access audit events (reads, moves, deletes, exports, Send As, Send on Behalf) within your RBAC scope",
		func(in mcpSearchMailboxAuditIn) (string, string, any, error) {
			vals := url.Values{}
			addAuditQueryStr(vals, "mailbox", in.Mailbox)
			addAuditQueryStr(vals, "actor", in.Actor)
			addAuditQueryStr(vals, "actor_type", in.ActorType)
			addAuditQueryStr(vals, "action", in.Action)
			addAuditQueryStr(vals, "source", in.Source)
			addAuditQueryStr(vals, "from", in.From)
			addAuditQueryStr(vals, "to", in.To)
			addAuditQueryStr(vals, "q", in.Query)
			if in.Limit > 0 {
				vals.Set("limit", strconv.Itoa(in.Limit))
			}
			if in.Offset > 0 {
				vals.Set("offset", strconv.Itoa(in.Offset))
			}
			q := ""
			if enc := vals.Encode(); enc != "" {
				q = "?" + enc
			}
			return http.MethodGet, "/admin/mailbox-audit" + q, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_mailbox_audit_settings",
		"Show global mailbox access audit policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mailbox-audit/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_mailbox_audit_settings",
		"Update global mailbox access audit policy settings",
		func(in mcpMailboxAuditSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/mailbox-audit/settings", in, nil
		})
}
