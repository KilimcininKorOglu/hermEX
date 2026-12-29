package admin

import (
	"context"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

func (s *Server) registerAntispamTools(srv *mcp.Server, sess mcpSession) {
	s.registerAntispamScoringTools(srv, sess)
	s.registerAntispamRuleAndRelayTools(srv, sess)
}

func (s *Server) registerAntispamScoringTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_antispam", "Show global antispam scoring settings",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			cfg, _, err := s.dir.GetAntispamSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(cfg)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_antispam", "Update global antispam scoring settings and encrypted commercial reputation API keys", s.mcpSetAntispam)
	addMCPTool(srv, sess, tierSystemWrite, true, "retrain_bayes", "Trigger Bayesian antispam model retraining",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			id, err := s.dir.CreateTask("bayes-retrain", "", sess.auth.Username)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": id, "status": "queued"})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_greylist", "Update greylisting toggle and timings", s.mcpSetGreylist)
	mergeSettingsTool(srv, sess, "set_message_size", "Set maximum inbound/outbound message size", s.dir.GetMessageSizeSettings, s.dir.SetMessageSizeSettings)
	mergeSettingsTool(srv, sess, "set_inbound_rate", "Configure inbound SMTP rate limiting", s.dir.GetRateLimitSettings, s.dir.SetRateLimitSettings)
	mergeSettingsTool(srv, sess, "set_outbound_rate", "Configure outbound SMTP rate limiting", s.dir.GetOutboundSettings, s.dir.SetOutboundSettings)
}

func (s *Server) mcpSetAntispam(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
	cur, _, err := s.dir.GetAntispamSettings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	rest := withoutKeys(in.Settings,
		"spamhaus_dqs_key", "clear_spamhaus_dqs_key",
		"abuseipdb_api_key", "clear_abuseipdb_api_key",
		"virustotal_api_key", "clear_virustotal_api_key",
	)
	if err := mergeJSONInto(rest, &cur); err != nil {
		return errResult(err.Error()), nil
	}
	if err := applyMCPCommercialKeys(in.Settings, &cur); err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.dir.SetAntispamSettings(cur); err != nil {
		return errResult(err.Error()), nil
	}
	cur.HasSpamhausDQSKey = cur.SpamhausDQSKey != ""
	cur.HasAbuseIPDBAPIKey = cur.AbuseIPDBAPIKey != ""
	cur.HasVirusTotalAPIKey = cur.VirusTotalAPIKey != ""
	return jsonResult(cur)
}

func withoutKeys(src map[string]any, skip ...string) map[string]any {
	out := make(map[string]any, len(src))
	skipSet := make(map[string]bool, len(skip))
	for _, k := range skip {
		skipSet[k] = true
	}
	for k, v := range src {
		if !skipSet[k] {
			out[k] = v
		}
	}
	return out
}

func applyMCPCommercialKeys(m map[string]any, dst *directory.AntispamSettings) error {
	if err := applyOneMCPSecret(m, "spamhaus_dqs_key", "clear_spamhaus_dqs_key", &dst.SpamhausDQSKey); err != nil {
		return err
	}
	if err := applyOneMCPSecret(m, "abuseipdb_api_key", "clear_abuseipdb_api_key", &dst.AbuseIPDBAPIKey); err != nil {
		return err
	}
	return applyOneMCPSecret(m, "virustotal_api_key", "clear_virustotal_api_key", &dst.VirusTotalAPIKey)
}

func applyOneMCPSecret(m map[string]any, keyName, clearName string, dst *string) error {
	if rawClear, ok := m[clearName]; ok {
		b, okBool := rawClear.(bool)
		if !okBool {
			return errSentinel(clearName + " must be a boolean")
		}
		if b {
			*dst = ""
			return nil
		}
	}
	if rawVal, ok := m[keyName]; ok {
		s, okStr := rawVal.(string)
		if !okStr {
			return errSentinel(keyName + " must be a string")
		}
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			*dst = trimmed
		}
	}
	return nil
}

func withoutMapKey(src map[string]any, skip string) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		if k != skip {
			out[k] = v
		}
	}
	return out
}

func (s *Server) mcpSetGreylist(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
	if on, ok := in.Settings["enabled"].(bool); ok {
		if err := s.dir.SetGreylistEnabled(on); err != nil {
			return errResult(err.Error()), nil
		}
	}
	timingsMap := withoutMapKey(in.Settings, "enabled")
	timings, _, err := s.dir.GetGreylistTimings()
	if err != nil {
		return errResult(err.Error()), nil
	}
	if err := mergeJSONInto(timingsMap, &timings); err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.dir.SetGreylistTimings(timings); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("greylist updated"), nil
}

func (s *Server) registerAntispamRuleAndRelayTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "set_global_gateway", "Configure or clear global outbound SMTP relay gateway",
		func(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
			return s.mcpSetGlobalGateway(in)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_sender_rules", "List global sender allow/block rules",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			rules, err := s.dir.ListSenderRules()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(rules)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "add_sender_rule", "Add a global sender allow/block rule",
		func(_ context.Context, in mcpSenderRuleIn) (*mcp.CallToolResult, error) {
			action := strings.ToLower(strings.TrimSpace(in.Action))
			if action == "" {
				action = "block"
			}
			if err := s.dir.SetSenderRule(strings.TrimSpace(in.Pattern), action); err != nil {
				return errResult(err.Error()), nil
			}
			return textResult("sender rule saved"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_sender_rule", "Delete a global sender allow/block rule",
		func(_ context.Context, in mcpPatternIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.DeleteSenderRule(strings.TrimSpace(in.Pattern))
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("sender rule not found"), nil
			}
			return textResult("sender rule deleted"), nil
		})
	s.registerQuarantineAndRelayConfigTools(srv, sess)
}

func (s *Server) mcpClearGlobalGateway() (*mcp.CallToolResult, error) {
	removed, err := s.dir.DeleteSMTPGateway("")
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !removed {
		return textResult("global gateway already empty"), nil
	}
	return textResult("global gateway cleared"), nil
}

func (s *Server) mcpSetGlobalGateway(in mcpMapIn) (*mcp.CallToolResult, error) {
	if clr, ok := in.Settings["clear"].(bool); ok && clr {
		return s.mcpClearGlobalGateway()
	}
	cur, found, err := s.dir.GetSMTPGateway("")
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !found {
		cur = directory.SMTPGateway{}
	}
	if err := mergeJSONInto(withoutMapKey(in.Settings, "clear"), &cur); err != nil {
		return errResult(err.Error()), nil
	}
	if err := s.dir.SetSMTPGateway("", cur); err != nil {
		return errResult(err.Error()), nil
	}
	cur.Password = ""
	return jsonResult(cur)
}

type mcpListAVQuarantineIn struct {
	Status       string `json:"status,omitempty" jsonschema:"held or released"`
	RequestsOnly bool   `json:"requests_only,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

type mcpReleaseAVQuarantineIn struct {
	ID         int64    `json:"id"`
	Recipients []string `json:"recipients,omitempty"`
	Reason     string   `json:"reason,omitempty"`
}

func (s *Server) registerQuarantineAndRelayConfigTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQuarantineRead, false, "list_av_quarantine", "List antivirus-quarantined messages",
		func(in mcpListAVQuarantineIn) (string, string, any, error) {
			path := "/admin/av-quarantine" + buildAVQuarantineQuery(in.Status, in.RequestsOnly, in.Limit)
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierQuarantineSystemWrite, true, "release_quarantine", "Release and deliver an antivirus-quarantined message",
		func(in mcpReleaseAVQuarantineIn) (string, string, any, error) {
			return http.MethodPost, pathFmt("/admin/av-quarantine/%d/release", in.ID),
				map[string]any{"recipients": in.Recipients, "reason": in.Reason}, nil
		})
	s.registerExtendedQuarantineTools(srv, sess)
	addMCPTool(srv, sess, tierQuarantineSystemRead, false, "spam_history", "List recent antispam verdicts",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			rows, err := s.dir.RecentSpamVerdicts(200)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(rows)
		})
	mergeSettingsTool(srv, sess, "set_autoreply_settings", "Configure out-of-office subject prefix", s.dir.GetAutoReplySettings, s.dir.SetAutoReplySettings)
	mergeSettingsTool(srv, sess, "set_relay_settings", "Configure outbound relay retry, priority lanes, RFC 4865 FUTURERELEASE, RFC 2852 DELIVERBY, RFC 9422 LIMITS, RFC 7293 RRVS, RFC 3865 NO-SOLICITING, XCLIENT, and greet_pause", s.dir.GetRelaySettings, s.dir.SetRelaySettings)
	mergeSettingsTool(srv, sess, "set_digest_settings", "Configure quarantine digest interval and base URL", s.dir.GetDigestSettings, s.dir.SetDigestSettings)
}

func (s *Server) registerLimitsTools(srv *mcp.Server, sess mcpSession) {
	s.registerNetworkLimitTools(srv, sess)
	s.registerRetentionTools(srv, sess)
	s.registerSieveGlobalTools(srv, sess)
	s.registerLMTPTools(srv, sess)
	s.registerMilterMCPTools(srv, sess)
}

func (s *Server) registerNetworkLimitTools(srv *mcp.Server, sess mcpSession) {
	mergeSettingsTool(srv, sess, "set_conn_limits", "Configure IMAP/POP3/SMTP connection limits", s.dir.GetConnLimitSettings, s.dir.SetConnLimitSettings)
	mergeSettingsTool(srv, sess, "set_http_limits", "Configure HTTP request rate limits", s.dir.GetHTTPRateLimitSettings, s.dir.SetHTTPRateLimitSettings)
	mergeSettingsTool(srv, sess, "set_login_lockout", "Configure failed-login lockout thresholds", s.dir.GetLoginLockoutSettings, s.dir.SetLoginLockoutSettings)
	addMCPTool(srv, sess, tierSystemWrite, true, "set_password_policy", "Configure minimum password length policy",
		func(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
			var wrap struct {
				MinLength int `json:"min_length"`
			}
			if err := mergeJSONInto(in.Settings, &wrap); err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetMinPasswordLength(wrap.MinLength); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]int{"min_length": wrap.MinLength})
		})
	mergeSettingsTool(srv, sess, "set_fetch_policy", "Configure external fetchmail internal-network policy", s.dir.GetFetchSettings, s.dir.SetFetchSettings)
	mergeSettingsTool(srv, sess, "set_size_limits", "Configure protocol request and command line size limits", s.dir.GetSizeLimits, s.dir.SetSizeLimits)
	mergeSettingsTool(srv, sess, "set_sieve_settings", "Configure Sieve evaluation order and ManageSieve script limits",
		func() (directory.SieveSettings, bool, error) {
			cfg, err := resolvedSieveSettings(s.dir)
			return cfg, err == nil, err
		},
		func(cfg directory.SieveSettings) error {
			if !validateSieveSettings(cfg) {
				return errSentinel("invalid Sieve settings")
			}
			return s.dir.SetSieveSettings(cfg)
		})
	mergeSettingsTool(srv, sess, "set_jmap_settings", "Configure JMAP limits, PushEnabled, WebSocketEnabled, MaxSizeBlobSet, and MaxPushSubscriptions",
		func() (directory.JMAPSettings, bool, error) {
			cfg, err := resolvedJMAPSettings(s.dir)
			return cfg, err == nil, err
		}, s.dir.SetJMAPSettings)
}

func (s *Server) registerRetentionTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemWrite, true, "set_log_retention", "Configure central log retention days",
		func(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
			var wrap struct {
				Days int `json:"days"`
			}
			if err := mergeJSONInto(in.Settings, &wrap); err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetLogRetentionDays(wrap.Days); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]int{"days": wrap.Days})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_log_spill", "Configure log spill limit in MB",
		func(_ context.Context, in mcpMapIn) (*mcp.CallToolResult, error) {
			var wrap struct {
				LimitMB int `json:"limit_mb"`
			}
			if err := mergeJSONInto(in.Settings, &wrap); err != nil {
				return errResult(err.Error()), nil
			}
			if err := s.dir.SetLogSpillLimitMB(wrap.LimitMB); err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]int{"limit_mb": wrap.LimitMB})
		})
	mergeSettingsTool(srv, sess, "set_dumpster_retention", "Configure recoverable deleted-items retention days", s.dir.GetRecoverableSettings, s.dir.SetRecoverableSettings)
	mergeSettingsTool(srv, sess, "set_spam_retention", "Configure spam history retention count", s.dir.GetSpamHistorySettings, s.dir.SetSpamHistorySettings)
	mergeSettingsTool(srv, sess, "set_mail_report_retention", "Configure DMARC/TLS-RPT report retention days", s.dir.GetMailReportSettings, s.dir.SetMailReportSettings)
	mergeSettingsTool(srv, sess, "set_dmarc_sending", "Enable or disable outbound DMARC aggregate reporting", s.dir.GetDMARCReportSettings, s.dir.SetDMARCReportSettings)
	mergeSettingsTool(srv, sess, "set_tlsrpt_sending", "Enable or disable outbound SMTP TLS-RPT (RFC 8460) reporting", s.dir.GetTLSRPTReportSettings, s.dir.SetTLSRPTReportSettings)
}
