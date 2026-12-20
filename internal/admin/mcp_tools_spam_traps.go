package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSpamTrapIDIn struct {
	ID int64 `json:"id" jsonschema:"spam trap ID"`
}

type mcpSpamTrapSettingsIn struct {
	Enabled              *bool    `json:"enabled,omitempty"`
	DefaultSMTPAction    *string  `json:"default_smtp_action,omitempty"`
	DropMixedRecipients  *bool    `json:"drop_mixed_recipients,omitempty"`
	AutoTrainBayes       *bool    `json:"auto_train_bayes,omitempty"`
	BayesWeight          *int     `json:"bayes_weight,omitempty"`
	BayesDedupHours      *int     `json:"bayes_dedup_hours,omitempty"`
	AutoBlockIP          *bool    `json:"auto_block_ip,omitempty"`
	BlockIPThreshold     *int     `json:"block_ip_threshold,omitempty"`
	BlockIPTTLHours      *int     `json:"block_ip_ttl_hours,omitempty"`
	AutoBlockDomain      *bool    `json:"auto_block_domain,omitempty"`
	BlockDomainThreshold *int     `json:"block_domain_threshold,omitempty"`
	BlockWindowMinutes   *int     `json:"block_window_minutes,omitempty"`
	ProtectFreeProviders *bool    `json:"protect_free_providers,omitempty"`
	ExemptIPs            []string `json:"exempt_ips,omitempty"`
	ExemptDomains        []string `json:"exempt_domains,omitempty"`
	AlertTargetIDs       []int64  `json:"alert_target_ids,omitempty"`
	HitRetentionDays     *int     `json:"hit_retention_days,omitempty"`
}

type mcpCreateSpamTrapIn struct {
	Address    string `json:"address" jsonschema:"spam trap email address"`
	TrapType   string `json:"trap_type,omitempty" jsonschema:"pristine or recycled"`
	SMTPAction string `json:"smtp_action,omitempty" jsonschema:"sink, reject, or empty for default"`
	Enabled    *bool  `json:"enabled,omitempty"`
	Note       string `json:"note,omitempty"`
}

type mcpUpdateSpamTrapIn struct {
	ID         int64   `json:"id" jsonschema:"spam trap ID"`
	TrapType   *string `json:"trap_type,omitempty"`
	SMTPAction *string `json:"smtp_action,omitempty"`
	Enabled    *bool   `json:"enabled,omitempty"`
	Note       *string `json:"note,omitempty"`
}

type mcpListSpamTrapHitsIn struct {
	TrapID       int64  `json:"trap_id,omitempty"`
	RemoteIP     string `json:"remote_ip,omitempty"`
	SenderDomain string `json:"sender_domain,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type mcpSpamTrapStatsIn struct {
	Hours int `json:"hours,omitempty"`
}

type mcpListSpamTrapBlockedIPsIn struct {
	IncludeExpired bool `json:"include_expired,omitempty"`
}

type mcpBlockSpamTrapIPIn struct {
	IP       string `json:"ip" jsonschema:"client IP address to block"`
	Reason   string `json:"reason,omitempty"`
	TTLHours int    `json:"ttl_hours,omitempty"`
}

type mcpUnblockSpamTrapIPIn struct {
	IP string `json:"ip" jsonschema:"client IP address to unblock"`
}

type mcpTestSpamTrapIn struct {
	Address  string `json:"address"`
	RemoteIP string `json:"remote_ip,omitempty"`
	MailFrom string `json:"mail_from,omitempty"`
}

func (s *Server) registerSpamTrapTools(srv *mcp.Server, sess mcpSession) {
	s.registerSpamTrapPolicyTools(srv, sess)
	s.registerSpamTrapCRUDTools(srv, sess)
	s.registerSpamTrapOpsTools(srv, sess)
}

func (s *Server) registerSpamTrapPolicyTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"show_spam_trap_settings", "Show global SMTP spam trap / honeypot policy settings.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/spam-traps/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"set_spam_trap_settings", "Update global SMTP spam trap / honeypot policy settings.",
		func(in mcpSpamTrapSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/spam-traps/settings", spamTrapSettingsInput(in), nil
		})
}

func (s *Server) registerSpamTrapCRUDTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"list_spam_traps", "List configured spam trap addresses in the caller's scope.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/spam-traps", nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"create_spam_trap", "Create a new pristine or recycled spam trap address.",
		func(in mcpCreateSpamTrapIn) (string, string, any, error) {
			return http.MethodPost, "/admin/spam-traps", createSpamTrapInput(in), nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"update_spam_trap", "Update an existing spam trap configuration.",
		func(in mcpUpdateSpamTrapIn) (string, string, any, error) {
			if err := requirePositiveID("spam trap", in.ID); err != nil {
				return "", "", nil, err
			}
			body := updateSpamTrapInput{
				TrapType: in.TrapType, SMTPAction: in.SMTPAction, Enabled: in.Enabled, Note: in.Note,
			}
			return http.MethodPut, fmt.Sprintf("/admin/spam-traps/%d", in.ID), body, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECWrite, true,
		"delete_spam_trap", "Delete a spam trap address.",
		func(in mcpSpamTrapIDIn) (string, string, any, error) {
			if err := requirePositiveID("spam trap", in.ID); err != nil {
				return "", "", nil, err
			}
			return http.MethodDelete, fmt.Sprintf("/admin/spam-traps/%d", in.ID), nil, nil
		})
}

func (s *Server) registerSpamTrapOpsTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"list_spam_trap_hits", "List recent SMTP spam trap hit records.",
		func(in mcpListSpamTrapHitsIn) (string, string, any, error) {
			q := url.Values{}
			if in.TrapID > 0 {
				q.Set("trap_id", strconv.FormatInt(in.TrapID, 10))
			}
			if strings.TrimSpace(in.RemoteIP) != "" {
				q.Set("remote_ip", in.RemoteIP)
			}
			if strings.TrimSpace(in.SenderDomain) != "" {
				q.Set("sender_domain", in.SenderDomain)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/spam-traps/hits"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"spam_trap_stats", "Show aggregated spam trap statistics.",
		func(in mcpSpamTrapStatsIn) (string, string, any, error) {
			path := "/admin/spam-traps/stats"
			if in.Hours > 0 {
				path += "?hours=" + strconv.Itoa(in.Hours)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false,
		"list_spam_trap_blocked_ips", "List IPs blocked due to spam trap hits or manual blocks.",
		func(in mcpListSpamTrapBlockedIPsIn) (string, string, any, error) {
			path := "/admin/spam-traps/blocked-ips"
			if in.IncludeExpired {
				path += "?include_expired=1"
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"block_spam_trap_ip", "Manually block a client IP at SMTP MAIL FROM.",
		func(in mcpBlockSpamTrapIPIn) (string, string, any, error) {
			return http.MethodPost, "/admin/spam-traps/blocked-ips", blockSpamTrapIPInput(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"unblock_spam_trap_ip", "Remove a spam trap client IP block.",
		func(in mcpUnblockSpamTrapIPIn) (string, string, any, error) {
			clean := strings.TrimSpace(in.IP)
			if clean == "" {
				return "", "", nil, fmt.Errorf("ip is required")
			}
			return http.MethodDelete, "/admin/spam-traps/blocked-ips/" + url.PathEscape(clean), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true,
		"prune_spam_traps", "Prune expired IP blocks and aged spam trap hit logs.",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/spam-traps/prune", nil, nil
		})
	apiCallTool(s, srv, sess, tierAntiBECRead, false,
		"test_spam_trap", "Dry-run evaluate whether an SMTP message would match a spam trap or blocked IP.",
		func(in mcpTestSpamTrapIn) (string, string, any, error) {
			return http.MethodPost, "/admin/spam-traps/test", testSpamTrapInput(in), nil
		})
}
