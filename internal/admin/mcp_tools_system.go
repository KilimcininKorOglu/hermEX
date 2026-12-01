package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpIDIn struct {
	ID int64 `json:"id"`
}

type mcpQueueIDIn struct {
	ID string `json:"id"`
}

type mcpSenderRuleIn struct {
	Pattern string `json:"pattern"`
	Action  string `json:"action,omitempty" jsonschema:"allow or block"`
}

type mcpTLSCertIn struct {
	Name string `json:"name,omitempty"`
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
}

type mcpTLSModeIn struct {
	Mode       string `json:"mode" jsonschema:"manual or acme"`
	ACMEEmail  string `json:"acme_email,omitempty"`
	ACMECAURL  string `json:"acme_ca_url,omitempty"`
	ACMEAgreed bool   `json:"acme_agreed,omitempty"`
}

type mcpMTASTSIn struct {
	Enabled        bool   `json:"enabled"`
	Mode           string `json:"mode,omitempty" jsonschema:"testing, none, or enforce"`
	MaxAge         int    `json:"max_age,omitempty"`
	ConfirmEnforce bool   `json:"confirm_enforce,omitempty"`
}

type mcpHealthTargetIn struct {
	ID   int64  `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	URL  string `json:"url,omitempty"`
}

type mcpTailLogsIn struct {
	Subsystem string `json:"subsystem,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type mcpReportIn struct {
	Kind string `json:"kind" jsonschema:"dmarc, tlsrpt, or failure"`
	ID   int64  `json:"id,omitempty"`
}

type mcpCreateTokenIn struct {
	Name        string `json:"name"`
	Scope       string `json:"scope" jsonschema:"read or read_write"`
	User        string `json:"user,omitempty" jsonschema:"optional target admin (system admin only)"`
	ExpiresDays int    `json:"expires_days,omitempty"`
}

type mcpMapIn struct {
	Settings map[string]any `json:"settings"`
}

func (s *Server) registerSystemMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerAntispamTools(srv, sess)
	s.registerLimitsTools(srv, sess)
	s.registerReportsAndTLSTools(srv, sess)
	s.registerPolicyAPITools(srv, sess)
	s.registerQueueAndMonitoringTools(srv, sess)
}

func (s *Server) registerPolicyAPITools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_default_syncpolicy", "Configure global default ActiveSync policy",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/syncpolicy", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_defaults", "Configure global domain and user creation defaults",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/defaults", in.Settings, nil
		})
}

func (s *Server) registerQueueAndMonitoringTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "mailq", "List queued outbound messages",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mailq", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "flush_queue", "Retry a queued message immediately",
		func(in mcpQueueIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mailq/" + pathEscape(in.ID) + "/retry", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_queue_item", "Remove a message from the outbound queue",
		func(in mcpQueueIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/mailq/" + pathEscape(in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "status", "Check live daemon health status",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/status", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_all_devices", "List live ActiveSync mobile device sessions",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mobile-devices", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "taskq_status", "Show background admin task queue",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/tasq/status", nil, nil
		})
	addMCPTool(srv, sess, tierSystemRead, false, "tail_logs", "Read recent central logs",
		func(ctx context.Context, in mcpTailLogsIn) (*mcp.CallToolResult, error) {
			if s.logs == nil {
				return errResult("central log reader is not configured"), nil
			}
			limit := int64(in.Limit)
			if limit <= 0 || limit > 500 {
				limit = 200
			}
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			entries, err := s.logs.Recent(qctx, in.Subsystem, limit)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(entries)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_mailbox_failures", "List recent mailbox store failure events",
		func(ctx context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			if s.logs == nil {
				return errResult("central log reader is not configured"), nil
			}
			qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			entries, err := s.logs.RecentByEvent(qctx, mailboxUnusableEvent, 200)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(entries)
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, false, "list_mcp_tokens", "List MCP Bearer tokens (all for system admin, own otherwise)",
		func(mcpEmptyIn) (string, string, any, error) {
			all := ""
			if hasPerm(sess.perms, "system", "") {
				all = "?all=1"
			}
			return http.MethodGet, "/admin/mcp-tokens" + all, nil, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, true, "create_mcp_token", "Create a new MCP Bearer token",
		func(in mcpCreateTokenIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mcp-tokens", in, nil
		})
	apiCallTool(s, srv, sess, tierAnyAdmin, true, "revoke_mcp_token", "Revoke an MCP Bearer token by ID",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/mcp-tokens/%d", in.ID), nil, nil
		})
}
