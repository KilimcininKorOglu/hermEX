package admin

import (
	"fmt"
	"net/http"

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
	s.registerQueueAndTLSTools(srv, sess)
	s.registerPolicyAndRetentionTools(srv, sess)
	s.registerMonitoringAndTokenTools(srv, sess)
}

func (s *Server) registerAntispamTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_antispam", "Show global antispam scoring settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/antispam/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_antispam", "Update global antispam scoring settings",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/settings", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "retrain_bayes", "Trigger Bayesian antispam model retraining",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/antispam/retrain", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_greylist", "Update greylisting toggle and timings",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/greylist", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_message_size", "Set maximum inbound/outbound message size",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/message-size", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_inbound_rate", "Configure inbound SMTP rate limiting",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/ratelimit", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_outbound_rate", "Configure outbound SMTP rate limiting",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/outbound", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_global_gateway", "Configure global outbound SMTP relay gateway",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/gateway", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_sender_rules", "List global sender allow/block rules",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sender-access", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "add_sender_rule", "Add a global sender allow/block rule",
		func(in mcpSenderRuleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sender-access", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_sender_rule", "Delete a global sender allow/block rule",
		func(in mcpSenderRuleIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/sender-access?pattern=" + pathEscape(in.Pattern), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_av_quarantine", "List antivirus-quarantined messages",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/avquarantine", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "release_quarantine", "Release an antivirus-quarantined message",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodPost, fmt.Sprintf("/admin/avquarantine/%d/release", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "spam_history", "List recent antispam verdicts",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/spam-history", nil, nil
		})
}

func (s *Server) registerQueueAndTLSTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "mailq", "List queued outbound messages",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mailq", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "flush_queue", "Retry a queued message immediately",
		func(in mcpQueueIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mailq/retry", map[string]string{"id": in.ID}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_queue_item", "Remove a message from the outbound queue",
		func(in mcpQueueIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/mailq/" + pathEscape(in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_tls_certs", "List stored TLS certificates",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/tls/certs", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "upload_tls_cert", "Upload a manual TLS certificate and key",
		func(in mcpTLSCertIn) (string, string, any, error) {
			return http.MethodPost, "/admin/tls/certs", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_tls_cert", "Delete a stored TLS certificate",
		func(in mcpTLSCertIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/tls/certs?name=" + pathEscape(in.Name), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_tls_mode", "Configure TLS mode (manual or acme)",
		func(in mcpTLSModeIn) (string, string, any, error) {
			return http.MethodPut, "/admin/tls/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_tls_acme", "Configure ACME (Let's Encrypt) certificate provisioning",
		func(in mcpTLSModeIn) (string, string, any, error) {
			in.Mode = "acme"
			return http.MethodPut, "/admin/tls/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_mtasts", "Configure server MTA-STS policy",
		func(in mcpMTASTSIn) (string, string, any, error) {
			return http.MethodPut, "/admin/mtasts", in, nil
		})
}

func (s *Server) registerPolicyAndRetentionTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_conn_limits", "Configure IMAP/POP3/SMTP connection limits",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits/connections", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_http_limits", "Configure HTTP request rate limits",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits/requestrate", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_login_lockout", "Configure failed-login lockout thresholds",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits/loginlockout", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_password_policy", "Configure minimum password length policy",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits/passwordpolicy", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_fetch_policy", "Configure external fetchmail internal-network policy",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits/fetchpolicy", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_size_limits", "Configure protocol request and command line size limits",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/limits", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_log_retention", "Configure central log retention days",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/log-retention", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_log_spill", "Configure log spill limit in MB",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/log-spill", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_dumpster_retention", "Configure recoverable deleted-items retention days",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/recoverable-retention", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_default_syncpolicy", "Configure global default ActiveSync policy",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/syncpolicy", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_defaults", "Configure global domain and user creation defaults",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/defaults", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_spam_retention", "Configure spam history retention count",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/spam-history/retention", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_mail_report_retention", "Configure DMARC/TLS-RPT report retention days",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/reports/retention", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_dmarc_sending", "Enable or disable outbound DMARC aggregate reporting",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/reports/dmarc-sending", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_autoreply_settings", "Configure out-of-office subject prefix",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/autoreply", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_relay_settings", "Configure outbound relay retry backoff and max attempts",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/relay", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_digest_settings", "Configure quarantine digest interval and base URL",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/antispam/digest", in.Settings, nil
		})
}

func (s *Server) registerMonitoringAndTokenTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_mail_reports", "List DMARC, TLS-RPT, or failure reports",
		func(in mcpReportIn) (string, string, any, error) {
			kind := in.Kind
			if kind == "" {
				kind = "dmarc"
			}
			return http.MethodGet, "/admin/reports?kind=" + pathEscape(kind), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_mail_report", "Show a specific DMARC, TLS-RPT, or failure report",
		func(in mcpReportIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/reports/%s/%d", pathEscape(in.Kind), in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "status", "Check live daemon health status",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/status", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_health_targets", "List configured daemon health targets",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/status/targets", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "add_health_target", "Add a daemon health target",
		func(in mcpHealthTargetIn) (string, string, any, error) {
			return http.MethodPost, "/admin/status/targets", map[string]string{"name": in.Name, "url": in.URL}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_health_target", "Delete a daemon health target by ID",
		func(in mcpHealthTargetIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/status/targets/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_all_devices", "List live ActiveSync mobile device sessions",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sessions", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "taskq_status", "Show background admin task queue",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/tasks", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "tail_logs", "Read recent central logs",
		func(in mcpTailLogsIn) (string, string, any, error) {
			path := "/admin/logs"
			if in.Subsystem != "" {
				path += "?subsystem=" + pathEscape(in.Subsystem)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_mailbox_failures", "List recent mailbox store failure events",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mailbox-failures", nil, nil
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
