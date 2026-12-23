package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpIPDefenseSettingsIn struct {
	Enabled                  *bool `json:"enabled,omitempty"`
	AuthFailThreshold        *int  `json:"auth_fail_threshold,omitempty"`
	RcptEnumThreshold        *int  `json:"rcpt_enum_threshold,omitempty"`
	VrfyEnumThreshold        *int  `json:"vrfy_enum_threshold,omitempty"`
	WebEnumThreshold         *int  `json:"web_enum_threshold,omitempty"`
	WindowSeconds            *int  `json:"window_seconds,omitempty"`
	BanStep1Seconds          *int  `json:"ban_step1_seconds,omitempty"`
	BanStep2Seconds          *int  `json:"ban_step2_seconds,omitempty"`
	BanStep3Seconds          *int  `json:"ban_step3_seconds,omitempty"`
	BanEscalationWindowHours *int  `json:"ban_escalation_window_hours,omitempty"`
	TarpitEnabled            *bool `json:"tarpit_enabled,omitempty"`
	TarpitBaseMS             *int  `json:"tarpit_base_ms,omitempty"`
	TarpitMaxMS              *int  `json:"tarpit_max_ms,omitempty"`
	TarpitMaxConcurrent      *int  `json:"tarpit_max_concurrent,omitempty"`
	ExemptLoopback           *bool `json:"exempt_loopback,omitempty"`
	ExemptPrivate            *bool `json:"exempt_private,omitempty"`
	EventRetentionDays       *int  `json:"event_retention_days,omitempty"`
}

type mcpListIPBansIn struct {
	IncludeExpired bool `json:"include_expired,omitempty"`
}

type mcpBanIPIn struct {
	Target     string `json:"target"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
	Permanent  bool   `json:"permanent,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

type mcpUnbanIPIn struct {
	ID     int64  `json:"id,omitempty"`
	Target string `json:"target,omitempty"`
}

type mcpAddIPAllowIn struct {
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
}

type mcpDeleteIDIn struct {
	ID int64 `json:"id"`
}

type mcpListIPEventsIn struct {
	IP       string `json:"ip,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Kind     string `json:"kind,omitempty"`
	Action   string `json:"action,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	Offset   int    `json:"offset,omitempty"`
}

type mcpTestIPDefenseIn struct {
	IP   string `json:"ip"`
	Kind string `json:"kind,omitempty"`
}

func (s *Server) registerIPDefenseMCPTools(srv *mcp.Server, sess mcpSession) {
	registerIPDefensePolicyMCPTools(srv, sess, s)
	registerIPDefenseListMCPTools(srv, sess, s)
}

func registerIPDefensePolicyMCPTools(srv *mcp.Server, sess mcpSession, s *Server) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_ip_defense_settings",
		"Show built-in fail2ban IP defense and SMTP/Auth tarpit settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ip-defense/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_ip_defense_settings",
		"Update built-in fail2ban IP defense and SMTP/Auth tarpit settings",
		func(in mcpIPDefenseSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/ip-defense/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "get_ip_defense_stats",
		"Show active IP ban counts and 24-hour defense event totals",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ip-defense/stats", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "prune_ip_defense",
		"Prune expired non-permanent IP bans, stale counters, and aged defense events",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ip-defense/prune", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "test_ip_defense",
		"Dry-run evaluate an IP address against allowlists, exemptions, bans, and tarpit delay",
		func(in mcpTestIPDefenseIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ip-defense/test", in, nil
		})
}

func registerIPDefenseListMCPTools(srv *mcp.Server, sess mcpSession, s *Server) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_ip_bans",
		"List active (or all) IP/CIDR bans managed by built-in IP defense",
		func(in mcpListIPBansIn) (string, string, any, error) {
			path := "/admin/ip-defense/bans"
			if in.IncludeExpired {
				path += "?include_expired=true"
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "ban_ip",
		"Create or update a manual temporary or permanent IP/CIDR ban (loopback refused)",
		func(in mcpBanIPIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ip-defense/bans", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "unban_ip",
		"Remove an IP/CIDR ban by numeric ID or target IP/CIDR",
		func(in mcpUnbanIPIn) (string, string, any, error) {
			if in.ID > 0 {
				return http.MethodDelete, "/admin/ip-defense/bans/" + strconv.FormatInt(in.ID, 10), nil, nil
			}
			vals := url.Values{}
			vals.Set("target", in.Target)
			return http.MethodDelete, "/admin/ip-defense/bans?" + vals.Encode(), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_ip_allowlist",
		"List allowlisted IP addresses and CIDR prefixes exempt from banning and tarpitting",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/ip-defense/allowlist", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "add_ip_allowlist",
		"Add an IP address or CIDR prefix to the IP defense allowlist",
		func(in mcpAddIPAllowIn) (string, string, any, error) {
			return http.MethodPost, "/admin/ip-defense/allowlist", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_ip_allowlist",
		"Remove an IP defense allowlist entry by numeric ID",
		func(in mcpDeleteIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/ip-defense/allowlist/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_ip_defense_events",
		"List recent failure, ban, and blocked connection events from IP defense",
		func(in mcpListIPEventsIn) (string, string, any, error) {
			vals := url.Values{}
			addAuditQueryStr(vals, "ip", in.IP)
			addAuditQueryStr(vals, "protocol", in.Protocol)
			addAuditQueryStr(vals, "kind", in.Kind)
			addAuditQueryStr(vals, "action", in.Action)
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
			return http.MethodGet, "/admin/ip-defense/events" + q, nil, nil
		})
}
