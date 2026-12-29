package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
)

type mcpIDIn struct {
	ID int64 `json:"id"`
}

type mcpQueueIDIn struct {
	ID string `json:"id"`
}

type mcpDeviceInventoryIn struct {
	Domain     string `json:"domain,omitempty"`
	User       string `json:"user,omitempty"`
	Compliance string `json:"compliance,omitempty" jsonschema:"compliant, pending, not_compliant, externally_managed, no_policy, wipe_pending, or wiped"`
	OS         string `json:"os,omitempty"`
}

type mcpExportDeviceInventoryIn struct {
	mcpDeviceInventoryIn
	Format string `json:"format,omitempty" jsonschema:"json or csv (default json)"`
}

func buildDeviceInventoryMCPQuery(in mcpDeviceInventoryIn, format string) string {
	vals := url.Values{}
	addAuditQueryStr(vals, "domain", in.Domain)
	addAuditQueryStr(vals, "user", in.User)
	addAuditQueryStr(vals, "compliance", in.Compliance)
	addAuditQueryStr(vals, "os", in.OS)
	addAuditQueryStr(vals, "format", format)
	if enc := vals.Encode(); enc != "" {
		return "?" + enc
	}
	return ""
}

type mcpMailqIn struct {
	Lane string `json:"lane,omitempty" jsonschema:"optional priority lane filter: high, normal, bulk, or all"`
}

type mcpReprioritizeQueueIn struct {
	ID       string `json:"id"`
	Priority int    `json:"priority" jsonschema:"RFC 6710 MT-PRIORITY value (-9 to 9)"`
}

type mcpSenderRuleIn struct {
	Pattern string `json:"pattern"`
	Action  string `json:"action,omitempty" jsonschema:"allow or block"`
}

type mcpPatternIn struct {
	Pattern string `json:"pattern"`
}

type mcpTLSCertIn struct {
	Name string `json:"name"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

type mcpNameIn struct {
	Name string `json:"name"`
}

type mcpTLSModeIn struct {
	Mode          string `json:"mode" jsonschema:"manual or acme"`
	ACMEEmail     string `json:"acme_email,omitempty"`
	ACMECAURL     string `json:"acme_ca_url,omitempty"`
	ACMEAgreed    bool   `json:"acme_agreed,omitempty"`
	ACMEChallenge string `json:"acme_challenge,omitempty" jsonschema:"tls-alpn-01, dns-01, or auto"`
	ACMEWildcard  *bool  `json:"acme_wildcard,omitempty"`
	SMIMECipher   string `json:"smime_cipher,omitempty" jsonschema:"aes-256-gcm or aes-256-cbc"`
	PQCEnabled    *bool  `json:"pqc_enabled,omitempty" jsonschema:"enable X25519MLKEM768 hybrid post-quantum TLS"`
}

type mcpACMEDNSProviderCreateIn struct {
	Name                      string            `json:"name"`
	Provider                  string            `json:"provider" jsonschema:"cloudflare, route53, hetzner, digitalocean, powerdns, rfc2136, acmedns, or webhook"`
	IsDefault                 bool              `json:"is_default,omitempty"`
	Enabled                   *bool             `json:"enabled,omitempty"`
	DomainPatterns            []string          `json:"domain_patterns,omitempty"`
	Config                    map[string]string `json:"config,omitempty"`
	Credentials               map[string]string `json:"credentials,omitempty"`
	OverrideDomain            string            `json:"override_domain,omitempty"`
	Resolvers                 []string          `json:"resolvers,omitempty"`
	TTLSeconds                int               `json:"ttl_seconds,omitempty"`
	PropagationDelaySeconds   int               `json:"propagation_delay_seconds,omitempty"`
	PropagationTimeoutSeconds int               `json:"propagation_timeout_seconds,omitempty"`
}

type mcpACMEDNSProviderUpdateIn struct {
	ID                        int64             `json:"id"`
	Name                      string            `json:"name,omitempty"`
	Provider                  string            `json:"provider,omitempty"`
	IsDefault                 *bool             `json:"is_default,omitempty"`
	Enabled                   *bool             `json:"enabled,omitempty"`
	DomainPatterns            []string          `json:"domain_patterns,omitempty"`
	Config                    map[string]string `json:"config,omitempty"`
	Credentials               map[string]string `json:"credentials,omitempty"`
	ClearCredentials          bool              `json:"clear_credentials,omitempty"`
	OverrideDomain            *string           `json:"override_domain,omitempty"`
	Resolvers                 []string          `json:"resolvers,omitempty"`
	TTLSeconds                int               `json:"ttl_seconds,omitempty"`
	PropagationDelaySeconds   int               `json:"propagation_delay_seconds,omitempty"`
	PropagationTimeoutSeconds int               `json:"propagation_timeout_seconds,omitempty"`
}

type mcpDomainACMEDNSIn struct {
	DomainID          int64  `json:"domain_id"`
	ACMEDNSProviderID *int64 `json:"acme_dns_provider_id,omitempty"`
	ACMEWildcard      *bool  `json:"acme_wildcard,omitempty"`
}

type mcpAddBIMIRootIn struct {
	Label   string `json:"label"`
	CertPEM string `json:"cert_pem"`
}

type mcpBIMIRootIDIn struct {
	ID int64 `json:"id"`
}

type mcpMTASTSIn struct {
	Enabled        bool   `json:"enabled"`
	Mode           string `json:"mode,omitempty" jsonschema:"testing, none, or enforce"`
	MaxAge         int    `json:"max_age,omitempty"`
	ConfirmEnforce bool   `json:"confirm_enforce,omitempty"`
}

type mcpAddHealthTargetIn struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type mcpTailLogsIn struct {
	Subsystem string `json:"subsystem,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type mcpListReportsIn struct {
	Kind string `json:"kind" jsonschema:"dmarc, tlsrpt, or failure"`
}

type mcpReportIn struct {
	Kind string `json:"kind" jsonschema:"dmarc, tlsrpt, or failure"`
	ID   int64  `json:"id"`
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
	s.registerIRMTools(srv, sess)
	s.registerItemVersioningTools(srv, sess)
	s.registerUserMCPGovernanceTools(srv, sess)
	s.registerReportsAndTLSTools(srv, sess)
	s.registerPolicyAPITools(srv, sess)
	s.registerQueueAndMonitoringTools(srv, sess)
	s.registerSafetyNetMCPTools(srv, sess)
	s.registerServerTools(srv, sess)
	s.registerEgressTools(srv, sess)
	s.registerDNSBLTools(srv, sess)
	s.registerDeclarativeConfigTools(srv, sess)
	s.registerClusterHATools(srv, sess)
	s.registerStructuredCardTools(srv, sess)
	s.registerMeetingPollTools(srv, sess)
	s.registerVotingButtonTools(srv, sess)
	s.registerSpamTrapTools(srv, sess)
	s.registerRoutingMatrixTools(srv, sess)
}

func (s *Server) registerPolicyAPITools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_system_settings", "Show all global system settings (antispam, limits, retention, gateway, TLS, defaults)",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			out, err := s.collectSystemSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(out)
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_default_syncpolicy", "Configure global default ActiveSync policy",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/syncpolicy", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_defaults", "Configure global domain and user creation defaults",
		func(in mcpMapIn) (string, string, any, error) {
			return http.MethodPut, "/admin/defaults", in.Settings, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_dkim_rotation_defaults", "Show global scheduled DKIM key rotation defaults",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/dkim/rotation-defaults", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_dkim_rotation_defaults", "Configure global scheduled DKIM key rotation defaults",
		func(in dkimRotationDefaultsInput) (string, string, any, error) {
			return http.MethodPut, "/admin/dkim/rotation-defaults", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_unsubscribe_settings", "Show global RFC 8058 newsletter unsubscribe policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/unsubscribe-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_unsubscribe_settings", "Configure global RFC 8058 newsletter unsubscribe policy settings",
		func(in mcpUnsubscribeSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/unsubscribe-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_rss_settings", "Show global Webmail RSS and Atom feed policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/rss-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_rss_settings", "Configure global Webmail RSS and Atom feed policy settings",
		func(in mcpRSSSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/rss-settings", in, nil
		})
	s.registerTeamOOOMCPTools(srv, sess)
	s.registerKanbanMCPTools(srv, sess)
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_privacy_proxy_settings", "Show global Webmail privacy image proxy and tracker blocker settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/privacy-proxy-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_privacy_proxy_settings", "Configure global Webmail privacy image proxy and tracker blocker settings",
		func(in mcpPrivacyProxySettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/privacy-proxy-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_document_preview_settings", "Show global Webmail document preview and ONLYOFFICE settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/document-preview-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_document_preview_settings", "Configure global Webmail document preview and ONLYOFFICE settings",
		func(in mcpDocumentPreviewSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/document-preview-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_recurring_mail_settings", "Show global recurring scheduled email policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/recurring-mail-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_recurring_mail_settings", "Configure global recurring scheduled email policy settings",
		func(in mcpRecurringMailSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/recurring-mail-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_recurring_mail_rules", "List recurring scheduled email rules across users",
		func(in mcpListRecurringMailRulesIn) (string, string, any, error) {
			return http.MethodGet, recurringMailRulesPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_masked_email_settings", "Show global disposable masked email policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/masked-email-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_masked_email_settings", "Configure global disposable masked email policy settings",
		func(in mcpMaskedEmailSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/masked-email-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_masked_emails", "List disposable masked email aliases visible to the caller",
		func(in mcpListMaskedEmailsIn) (string, string, any, error) {
			q := url.Values{}
			if in.DomainID > 0 {
				q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
			}
			if strings.TrimSpace(in.State) != "" {
				q.Set("state", strings.TrimSpace(in.State))
			}
			if strings.TrimSpace(in.Q) != "" {
				q.Set("q", strings.TrimSpace(in.Q))
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/masked-emails"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_masked_email_state", "Change a masked email lifecycle state (pending, enabled, disabled, or deleted)",
		func(in mcpSetMaskedEmailStateIn) (string, string, any, error) {
			id := strings.TrimSpace(in.ID)
			if id == "" {
				return "", "", nil, errors.New("id is required")
			}
			return http.MethodPut, "/admin/masked-emails/" + url.PathEscape(id) + "/state", map[string]string{"state": in.State}, nil
		})
}

type mcpMaskedEmailSettingsIn struct {
	Enabled            *bool   `json:"enabled,omitempty" jsonschema:"Enable disposable masked emails in Webmail and JMAP"`
	MaxPerUser         *int    `json:"max_per_user,omitempty" jsonschema:"Maximum active and muted masked emails per user (1..1000)"`
	DefaultFormat      *string `json:"default_format,omitempty" jsonschema:"Default alias format: words or alnum"`
	AllowCustomPrefix  *bool   `json:"allow_custom_prefix,omitempty" jsonschema:"Allow users to pass an optional short prefix"`
	AllowDomainAliases *bool   `json:"allow_domain_aliases,omitempty" jsonschema:"Allow creating masked emails on active domain aliases"`
}

type mcpListMaskedEmailsIn struct {
	DomainID int64  `json:"domain_id,omitempty" jsonschema:"Optional domain ID filter"`
	State    string `json:"state,omitempty" jsonschema:"Optional state filter: pending, enabled, disabled, deleted"`
	Q        string `json:"q,omitempty" jsonschema:"Optional search text"`
	Limit    int    `json:"limit,omitempty" jsonschema:"Maximum rows to return (default 200, max 500)"`
}

type mcpSetMaskedEmailStateIn struct {
	ID    string `json:"id" jsonschema:"Masked email public ID (e.g. me-...)"`
	State string `json:"state" jsonschema:"Target lifecycle state: pending, enabled, disabled, or deleted"`
}

type mcpPrivacyProxySettingsIn struct {
	Enabled             *bool     `json:"enabled,omitempty" jsonschema:"Enable Webmail privacy image proxy and tracker blocker layer"`
	ProxyRemoteImages   *bool     `json:"proxy_remote_images,omitempty" jsonschema:"Proxy legitimate remote images through server"`
	BlockTrackers       *bool     `json:"block_trackers,omitempty" jsonschema:"Block known tracker domains, paths, and hidden pixels"`
	Block1x1AtFetch     *bool     `json:"block_1x1_at_fetch,omitempty" jsonschema:"Block 1x1 raster tracking pixels detected at fetch time"`
	StripTrackingParams *bool     `json:"strip_tracking_params,omitempty" jsonschema:"Strip URL tracking parameters such as utm_* and fbclid"`
	MaxImageBytes       *int      `json:"max_image_bytes,omitempty" jsonschema:"Maximum proxied image payload in bytes (65536..20971520)"`
	HTTPTimeoutSec      *int      `json:"http_timeout_sec,omitempty" jsonschema:"Outbound proxy HTTP timeout in seconds (2..30)"`
	CacheTTLSec         *int      `json:"cache_ttl_sec,omitempty" jsonschema:"In-memory image cache TTL in seconds (0..86400)"`
	AllowInternalHTTP   *bool     `json:"allow_internal_http,omitempty" jsonschema:"Allow internal/private addresses for image proxy"`
	CustomBlockDomains  *[]string `json:"custom_block_domains,omitempty" jsonschema:"Additional tracker domains to block"`
	CustomAllowDomains  *[]string `json:"custom_allow_domains,omitempty" jsonschema:"Domains allowed even if matching built-in tracker rules"`
}

type mcpRecurringMailSettingsIn struct {
	Enabled                       *bool `json:"enabled,omitempty" jsonschema:"Enable recurring scheduled emails in Webmail"`
	MaxRulesPerUser               *int  `json:"max_rules_per_user,omitempty" jsonschema:"Max active rules per user (1..500)"`
	MinIntervalMinutes            *int  `json:"min_interval_minutes,omitempty" jsonschema:"Minimum schedule interval in minutes (1..1440)"`
	MaxRecipientsPerRule          *int  `json:"max_recipients_per_rule,omitempty" jsonschema:"Max recipients per rule (1..1000)"`
	AllowExternal                 *bool `json:"allow_external,omitempty" jsonschema:"Allow external recipient domains"`
	DefaultApprovalTimeoutMinutes *int  `json:"default_approval_timeout_minutes,omitempty" jsonschema:"Default approval timeout in minutes (15..10080)"`
}

type mcpListRecurringMailRulesIn struct {
	User   string `json:"user,omitempty" jsonschema:"Optional user email filter"`
	Status string `json:"status,omitempty" jsonschema:"Optional status filter: active, paused, completed"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum rows to return (default 200, max 500)"`
}

type mcpDocumentPreviewSettingsIn struct {
	Enabled                  *bool   `json:"enabled,omitempty" jsonschema:"Enable Webmail sandboxed document preview and attachment gallery"`
	MaxFileBytes             *int    `json:"max_file_bytes,omitempty" jsonschema:"Maximum previewed file size in bytes (1048576..52428800)"`
	AllowPDF                 *bool   `json:"allow_pdf,omitempty" jsonschema:"Allow PDF preview"`
	AllowOffice              *bool   `json:"allow_office,omitempty" jsonschema:"Allow DOCX, XLSX, and PPTX preview"`
	AllowEML                 *bool   `json:"allow_eml,omitempty" jsonschema:"Allow nested EML preview"`
	AllowCalendarContact     *bool   `json:"allow_calendar_contact,omitempty" jsonschema:"Allow ICS calendar and VCF contact preview"`
	AllowCode                *bool   `json:"allow_code,omitempty" jsonschema:"Allow source code and text preview"`
	AllowImages              *bool   `json:"allow_images,omitempty" jsonschema:"Allow raster image preview"`
	MaxCodeLines             *int    `json:"max_code_lines,omitempty" jsonschema:"Maximum rendered code lines (50..20000)"`
	OnlyOfficeEnabled        *bool   `json:"onlyoffice_enabled,omitempty" jsonschema:"Enable optional external ONLYOFFICE Docs viewer"`
	OnlyOfficeURL            *string `json:"onlyoffice_url,omitempty" jsonschema:"Base URL of the ONLYOFFICE Document Server"`
	OnlyOfficeJWTSecret      *string `json:"onlyoffice_jwt_secret,omitempty" jsonschema:"Optional HS256 JWT secret shared with ONLYOFFICE Docs (write-only)"`
	ClearOnlyOfficeJWTSecret *bool   `json:"clear_onlyoffice_jwt_secret,omitempty" jsonschema:"Clear stored ONLYOFFICE JWT secret"`
	OnlyOfficePublicBaseURL  *string `json:"onlyoffice_public_base_url,omitempty" jsonschema:"Optional public Webmail base URL reachable by ONLYOFFICE Docs"`
	OnlyOfficeAllowInternal  *bool   `json:"onlyoffice_allow_internal,omitempty" jsonschema:"Allow private/loopback ONLYOFFICE URLs"`
}

type mcpUnsubscribeSettingsIn struct {
	Enabled           *bool `json:"enabled,omitempty" jsonschema:"Enable Webmail newsletter unsubscribe manager"`
	AllowOneClickHTTP *bool `json:"allow_one_click_http,omitempty" jsonschema:"Allow RFC 8058 one-click HTTPS POST"`
	AllowMailto       *bool `json:"allow_mailto,omitempty" jsonschema:"Allow RFC 2369 mailto unsubscribe emails"`
	RequireDKIM       *bool `json:"require_dkim,omitempty" jsonschema:"Require verified DKIM covering List-Unsubscribe and List-Unsubscribe-Post"`
	HTTPTimeoutSec    *int  `json:"http_timeout_sec,omitempty" jsonschema:"Outbound unsubscribe HTTP timeout in seconds (2..30)"`
	MaxScanMessages   *int  `json:"max_scan_messages,omitempty" jsonschema:"Maximum messages scanned per mailbox (100..10000)"`
	AllowInternalHTTP *bool `json:"allow_internal_http,omitempty" jsonschema:"Allow internal/private addresses for unsubscribe POST"`
}

type mcpRSSSettingsIn struct {
	Enabled           *bool `json:"enabled,omitempty" jsonschema:"Enable Webmail RSS and Atom feed folders"`
	AllowInternalHTTP *bool `json:"allow_internal_http,omitempty" jsonschema:"Allow internal/private addresses for feed fetching"`
	HTTPTimeoutSec    *int  `json:"http_timeout_sec,omitempty" jsonschema:"Feed HTTP timeout in seconds (2..30)"`
	MinRefreshSec     *int  `json:"min_refresh_sec,omitempty" jsonschema:"Minimum refresh interval in seconds (60..86400)"`
	DefaultRefreshSec *int  `json:"default_refresh_sec,omitempty" jsonschema:"Default refresh interval in seconds (60..604800)"`
	MaxFeedBytes      *int  `json:"max_feed_bytes,omitempty" jsonschema:"Maximum feed response size in bytes (65536..20971520)"`
	MaxFeedsPerUser   *int  `json:"max_feeds_per_user,omitempty" jsonschema:"Maximum RSS/Atom feeds per user (1..100)"`
	MaxItemsPerFeed   *int  `json:"max_items_per_feed,omitempty" jsonschema:"Maximum retained items per feed folder (5..500)"`
}

type mcpKanbanSettingsIn struct {
	Enabled          *bool   `json:"enabled,omitempty" jsonschema:"Enable Webmail follow-up Mini Kanban board"`
	SyncFollowupFlag *bool   `json:"sync_followup_flag,omitempty" jsonschema:"Sync board moves with follow-up flags and IMAP \\Flagged"`
	IncludeFlagged   *bool   `json:"include_flagged,omitempty" jsonschema:"Include flagged messages without a board label in Todo"`
	TodoLabel        *string `json:"todo_label,omitempty" jsonschema:"Category label for the Todo column"`
	WaitingLabel     *string `json:"waiting_label,omitempty" jsonschema:"Category label for the Waiting column"`
	DoneLabel        *string `json:"done_label,omitempty" jsonschema:"Category label for the Done column"`
	MaxItems         *int    `json:"max_items,omitempty" jsonschema:"Maximum cards returned per board query (10..500)"`
}

func (s *Server) registerKanbanMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_kanban_settings", "Show global Webmail follow-up board (Mini Kanban) policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/kanban-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_kanban_settings", "Configure global Webmail follow-up board (Mini Kanban) policy settings",
		func(in mcpKanbanSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/kanban-settings", in, nil
		})
}

type mcpTeamOOOSettingsIn struct {
	Enabled                 *bool `json:"enabled,omitempty" jsonschema:"Enable Team OOO board and leave requests"`
	RequireManagerApproval  *bool `json:"require_manager_approval,omitempty" jsonschema:"Require manager or admin approval"`
	AutoCreateCalendarEvent *bool `json:"auto_create_calendar_event,omitempty" jsonschema:"Create calendar event on approval"`
	AutoEnableOOF           *bool `json:"auto_enable_oof,omitempty" jsonschema:"Enable mailbox OOF window on approval"`
	ShowWorkingElsewhere    *bool `json:"show_working_elsewhere,omitempty" jsonschema:"Show Working Elsewhere events on the board"`
	MaxWindowDays           *int  `json:"max_window_days,omitempty" jsonschema:"Maximum board date window in days (7..366)"`
	MaxMembers              *int  `json:"max_members,omitempty" jsonschema:"Maximum members per board query (1..200)"`
	MaxLeaveDays            *int  `json:"max_leave_days,omitempty" jsonschema:"Maximum days per leave request (1..366)"`
}

type mcpListLeaveRequestsIn struct {
	Status string `json:"status,omitempty" jsonschema:"Optional status filter (pending, approved, rejected, cancelled)"`
	User   string `json:"user,omitempty" jsonschema:"Optional requester email filter"`
}

type mcpDecideLeaveRequestIn struct {
	ID       int64  `json:"id" jsonschema:"Leave request ID"`
	Decision string `json:"decision" jsonschema:"Decision (approved, rejected, cancelled)"`
	Note     string `json:"note,omitempty" jsonschema:"Optional decision note"`
}

func (s *Server) registerTeamOOOMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_team_ooo_settings", "Show global Team OOO board and leave approval policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/team-ooo-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_team_ooo_settings", "Configure global Team OOO board and leave approval policy settings",
		func(in mcpTeamOOOSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/team-ooo-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_leave_requests", "List leave requests within your RBAC scope",
		func(in mcpListLeaveRequestsIn) (string, string, any, error) {
			return http.MethodGet, leaveRequestsMCPPath(in), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "decide_leave_request", "Approve, reject, or cancel a leave request",
		func(in mcpDecideLeaveRequestIn) (string, string, any, error) {
			return http.MethodPost, "/admin/leave-requests/" + strconv.FormatInt(in.ID, 10) + "/decide", map[string]string{
				"decision": in.Decision,
				"note":     in.Note,
			}, nil
		})
}

func leaveRequestsMCPPath(in mcpListLeaveRequestsIn) string {
	q := url.Values{}
	if st := strings.TrimSpace(in.Status); st != "" {
		q.Set("status", st)
	}
	if u := strings.TrimSpace(in.User); u != "" {
		q.Set("user", u)
	}
	if enc := q.Encode(); enc != "" {
		return "/admin/leave-requests?" + enc
	}
	return "/admin/leave-requests"
}

type settingEntry struct {
	key string
	fn  func() (any, error)
}

func optSetting[T any](fn func() (T, bool, error)) func() (any, error) {
	return func() (any, error) {
		v, found, err := fn()
		if err != nil {
			return nil, err
		}
		return map[string]any{"configured": found, "value": v}, nil
	}
}

func valSetting[T any](fn func() (T, error)) func() (any, error) {
	return func() (any, error) {
		return fn()
	}
}

func (s *Server) collectSystemSettings() (map[string]any, error) {
	out := map[string]any{}
	entries := []settingEntry{
		{"antispam", optSetting(s.dir.GetAntispamSettings)},
		{"greylist_enabled", valSetting(s.dir.GetGreylistEnabled)},
		{"greylist_timings", optSetting(s.dir.GetGreylistTimings)},
		{"message_size", optSetting(s.dir.GetMessageSizeSettings)},
		{"inbound_rate", optSetting(s.dir.GetRateLimitSettings)},
		{"outbound_rate", optSetting(s.dir.GetOutboundSettings)},
		{"global_gateway", s.readRedactedGlobalGateway},
		{"autoreply", optSetting(s.dir.GetAutoReplySettings)},
		{"relay", optSetting(s.dir.GetRelaySettings)},
		{"digest", optSetting(s.dir.GetDigestSettings)},
		{"conn_limits", optSetting(s.dir.GetConnLimitSettings)},
		{"http_limits", optSetting(s.dir.GetHTTPRateLimitSettings)},
		{"login_lockout", optSetting(s.dir.GetLoginLockoutSettings)},
		{"min_password_length", optSetting(s.dir.GetMinPasswordLength)},
		{"fetch_policy", optSetting(s.dir.GetFetchSettings)},
		{"migration_settings", optSetting(s.dir.GetMigrationSettings)},
		{"calendar_sharing", optSetting(s.dir.GetCalendarSharingSettings)},
		{"unsubscribe_settings", optSetting(s.dir.GetUnsubscribeSettings)},
		{"rss_settings", optSetting(s.dir.GetRSSSettings)},
		{"team_ooo_settings", optSetting(s.dir.GetTeamOOOSettings)},
		{"kanban_settings", optSetting(s.dir.GetKanbanSettings)},
		{"privacy_proxy_settings", optSetting(s.dir.GetPrivacyProxySettings)},
		{"document_preview_settings", s.readRedactedDocumentPreviewSettings},
		{"recurring_mail_settings", optSetting(s.dir.GetRecurringMailSettings)},
		{"structured_card_settings", optSetting(s.dir.GetStructuredCardSettings)},
		{"meeting_poll_settings", optSetting(s.dir.GetMeetingPollSettings)},
		{"contact_dedup_settings", optSetting(s.dir.GetContactDedupSettings)},
		{"masked_email_settings", optSetting(s.dir.GetMaskedEmailSettings)},
		{"mail_merge_settings", optSetting(s.dir.GetMailMergeSettings)},
		{"size_limits", optSetting(s.dir.GetSizeLimits)},
		{"sieve_settings", optSetting(s.dir.GetSieveSettings)},
		{"jmap_settings", optSetting(s.dir.GetJMAPSettings)},
		{"lmtp_settings", optSetting(s.dir.GetLMTPSettings)},
		{"irm_settings", optSetting(s.dir.GetIRMSettings)},
		{"item_version_settings", optSetting(s.dir.GetItemVersionSettings)},
		{"user_mcp_settings", optSetting(s.dir.GetUserMCPSettings)},
		{"jit_access_settings", optSetting(s.dir.GetJITAccessSettings)},
		{"security_center_settings", optSetting(s.dir.GetSecurityCenterSettings)},
		{"log_retention_days", optSetting(s.dir.GetLogRetentionDays)},
		{"log_spill_limit_mb", valSetting(s.dir.GetLogSpillLimitMB)},
		{"audit_settings", optSetting(s.dir.GetAuditSettings)},
		{"dumpster_retention", optSetting(s.dir.GetRecoverableSettings)},
		{"spam_retention", optSetting(s.dir.GetSpamHistorySettings)},
		{"mail_report_retention", optSetting(s.dir.GetMailReportSettings)},
		{"dmarc_sending", optSetting(s.dir.GetDMARCReportSettings)},
		{"tlsrpt_sending", optSetting(s.dir.GetTLSRPTReportSettings)},
		{"default_syncpolicy", valSetting(s.dir.GetDefaultSyncPolicy)},
		{"create_defaults", optSetting(func() (directory.CreateDefaults, bool, error) { return s.dir.GetCreateDefaults(0) })},
		{"tls_settings", optSetting(s.dir.GetTLSSettings)},
		{"dkim_rotation_defaults", optSetting(s.dir.GetDKIMRotationDefaults)},
		{"mtasts", optSetting(s.dir.GetMTASTSSettings)},
		{"observability", s.readRedactedObservabilitySettings},
	}
	for i := range entries {
		v, err := entries[i].fn()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entries[i].key, err)
		}
		out[entries[i].key] = v
	}
	return out, nil
}

func (s *Server) readRedactedObservabilitySettings() (any, error) {
	cfg, err := s.dir.GetObservabilitySettings()
	if err != nil {
		return nil, err
	}
	return redactObservabilitySettings(cfg), nil
}

func (s *Server) readRedactedGlobalGateway() (any, error) {
	gw, found, err := s.dir.GetSMTPGateway("")
	if err != nil {
		return nil, err
	}
	hasPass := gw.Password != ""
	gw.Password = ""
	return map[string]any{"configured": found, "password_set": hasPass, "value": gw}, nil
}

func (s *Server) registerQueueAndMonitoringTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierQueueRead, false, "mailq", "List queued outbound messages",
		func(in mcpMailqIn) (string, string, any, error) {
			path := "/admin/mailq"
			if lane := strings.TrimSpace(in.Lane); lane != "" {
				path += "?lane=" + url.QueryEscape(lane)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false, "mailq_summary", "Show outbound queue counts grouped by priority lane",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mailq/summary", nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true, "reprioritize_queue_item", "Change RFC 6710 MT-PRIORITY of a queued outbound message",
		func(in mcpReprioritizeQueueIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mailq/" + pathEscape(in.ID) + "/priority", map[string]any{"priority": in.Priority}, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true, "flush_queue", "Retry a queued message immediately",
		func(in mcpQueueIDIn) (string, string, any, error) {
			return http.MethodPost, "/admin/mailq/" + pathEscape(in.ID) + "/retry", nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueWrite, true, "delete_queue_item", "Remove a message from the outbound queue",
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
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_device_inventory", "List MDM-compliant ActiveSync device inventory within your RBAC scope",
		func(in mcpDeviceInventoryIn) (string, string, any, error) {
			return http.MethodGet, "/admin/mobile-devices/inventory" + buildDeviceInventoryMCPQuery(in, ""), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "export_device_inventory", "Export MDM-compliant ActiveSync device inventory as json or RFC 4180 csv",
		func(in mcpExportDeviceInventoryIn) (string, string, any, error) {
			fmtName := firstNonEmptyStr(strings.TrimSpace(in.Format), "json")
			return http.MethodGet, "/admin/mobile-devices/export" + buildDeviceInventoryMCPQuery(in.mcpDeviceInventoryIn, fmtName), nil, nil
		})
	apiCallTool(s, srv, sess, tierQueueRead, false, "taskq_status", "Show background admin task queue",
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
			if hasPerm(sess.perms, directory.PermSystemAdmin, "") || hasPerm(sess.perms, directory.PermSystemAdminRO, "") {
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

type mcpStructuredCardSettingsIn struct {
	Enabled              *bool `json:"enabled,omitempty" jsonschema:"Enable schema.org structured email cards in Webmail"`
	AllowJSONLD          *bool `json:"allow_jsonld,omitempty" jsonschema:"Parse application/ld+json schema.org blocks"`
	AllowMicrodata       *bool `json:"allow_microdata,omitempty" jsonschema:"Parse HTML Microdata itemscope/itemtype blocks"`
	RequireAuthPass      *bool `json:"require_auth_pass,omitempty" jsonschema:"Require SPF, DKIM, or DMARC pass on external mail"`
	AllowExternalActions *bool `json:"allow_external_actions,omitempty" jsonschema:"Allow https:// external action links on cards"`
	MaxCardsPerMessage   *int  `json:"max_cards_per_message,omitempty" jsonschema:"Max extracted cards per message (1..10)"`
	MaxHTMLBytes         *int  `json:"max_html_bytes,omitempty" jsonschema:"Max HTML body bytes scanned (32768..2097152)"`
}

func (s *Server) registerStructuredCardTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_structured_card_settings", "Show global Webmail schema.org structured card policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/structured-card-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_structured_card_settings", "Configure global Webmail schema.org structured card policy settings",
		func(in mcpStructuredCardSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/structured-card-settings", in, nil
		})
}

type mcpMeetingPollSettingsIn struct {
	Enabled                *bool `json:"enabled,omitempty" jsonschema:"Enable meeting polls in Webmail"`
	AllowExternalVoters    *bool `json:"allow_external_voters,omitempty" jsonschema:"Allow external voter email domains"`
	AllowOpenVoting        *bool `json:"allow_open_voting,omitempty" jsonschema:"Allow optional open voting links"`
	AllowCalendarHolds     *bool `json:"allow_calendar_holds,omitempty" jsonschema:"Allow tentative holds on organizer calendar"`
	AllowAutoSchedule      *bool `json:"allow_auto_schedule,omitempty" jsonschema:"Allow auto-scheduling on consensus"`
	MaxActivePollsPerUser  *int  `json:"max_active_polls_per_user,omitempty" jsonschema:"Max open polls per user (1..200)"`
	MaxSlotsPerPoll        *int  `json:"max_slots_per_poll,omitempty" jsonschema:"Max candidate slots per poll (2..30)"`
	MaxParticipantsPerPoll *int  `json:"max_participants_per_poll,omitempty" jsonschema:"Max participants per poll (1..200)"`
	DefaultExpiryDays      *int  `json:"default_expiry_days,omitempty" jsonschema:"Default expiry in days (1..90)"`
}

type mcpListMeetingPollsIn struct {
	Organizer string `json:"organizer,omitempty" jsonschema:"Optional organizer email filter"`
	Status    string `json:"status,omitempty" jsonschema:"Optional status filter: open, finalized, canceled"`
	Limit     int    `json:"limit,omitempty" jsonschema:"Maximum rows to return (default 200, max 500)"`
}

func (s *Server) registerMeetingPollTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_meeting_poll_settings", "Show global Meeting Polls (FindTime) policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/meeting-poll-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_meeting_poll_settings", "Configure global Meeting Polls (FindTime) policy settings",
		func(in mcpMeetingPollSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/meeting-poll-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_meeting_polls", "List meeting scheduling polls across organizers",
		func(in mcpListMeetingPollsIn) (string, string, any, error) {
			return http.MethodGet, meetingPollsPath(in), nil, nil
		})
}

func (s *Server) registerVotingButtonTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_voting_button_settings", "Show global Exchange Voting Buttons policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/voting-button-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_voting_button_settings", "Configure global Exchange Voting Buttons policy settings",
		func(in mcpVotingButtonSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/voting-button-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_voting_messages", "List tracked Exchange Voting Buttons messages",
		func(in mcpListVotingMessagesIn) (string, string, any, error) {
			return http.MethodGet, votingMessagesPath(in), nil, nil
		})
}

type mcpVotingButtonSettingsIn struct {
	Enabled              *bool `json:"enabled,omitempty" jsonschema:"Enable Exchange Voting Buttons"`
	AllowCustomOptions   *bool `json:"allow_custom_options,omitempty" jsonschema:"Allow custom semicolon-separated options"`
	AllowExternalTNEF    *bool `json:"allow_external_tnef,omitempty" jsonschema:"Send TNEF (winmail.dat) to external recipients"`
	AllowResponseComment *bool `json:"allow_response_comment,omitempty" jsonschema:"Allow optional vote comment"`
	MaxOptions           *int  `json:"max_options,omitempty" jsonschema:"Max options per message (2..20)"`
	MaxOptionLength      *int  `json:"max_option_length,omitempty" jsonschema:"Max option label length (5..100)"`
	MaxCommentLength     *int  `json:"max_comment_length,omitempty" jsonschema:"Max comment length (0..2000)"`
}

type mcpListVotingMessagesIn struct {
	Organizer string `json:"organizer,omitempty" jsonschema:"Optional organizer email filter"`
	Limit     int    `json:"limit,omitempty" jsonschema:"Maximum rows to return (default 200, max 500)"`
}

func votingMessagesPath(in mcpListVotingMessagesIn) string {
	q := url.Values{}
	if u := strings.TrimSpace(in.Organizer); u != "" {
		q.Set("organizer", u)
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	path := "/admin/voting-messages"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path
}

func meetingPollsPath(in mcpListMeetingPollsIn) string {
	q := url.Values{}
	if u := strings.TrimSpace(in.Organizer); u != "" {
		q.Set("organizer", u)
	}
	if st := strings.TrimSpace(in.Status); st != "" {
		q.Set("status", st)
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	path := "/admin/meeting-polls"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path
}

func recurringMailRulesPath(in mcpListRecurringMailRulesIn) string {
	q := url.Values{}
	if u := strings.TrimSpace(in.User); u != "" {
		q.Set("user", u)
	}
	if st := strings.TrimSpace(in.Status); st != "" {
		q.Set("status", st)
	}
	if in.Limit > 0 {
		q.Set("limit", strconv.Itoa(in.Limit))
	}
	path := "/admin/recurring-mail/rules"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	return path
}
