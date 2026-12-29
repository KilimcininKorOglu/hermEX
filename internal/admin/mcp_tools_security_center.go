package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSecCenterSettingsIn struct {
	Enabled                 *bool   `json:"enabled,omitempty"`
	GeoIPMMDBPath           *string `json:"geoip_mmdb_path,omitempty"`
	AlertEmailEnabled       *bool   `json:"alert_email_enabled,omitempty"`
	SuspiciousFailThreshold *int    `json:"suspicious_fail_threshold,omitempty"`
	SuspiciousWindowMin     *int    `json:"suspicious_window_min,omitempty"`
	RetentionDays           *int    `json:"retention_days,omitempty"`
	DedupWindowSec          *int    `json:"dedup_window_sec,omitempty"`
}

type mcpLoginHistoryIn struct {
	Email      string `json:"email,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	AlertsOnly bool   `json:"alerts_only,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type mcpRevokeAllAccessIn struct {
	Email string `json:"email"`
}

type mcpGeoIPUpdateIn struct {
	Enabled          *bool   `json:"enabled,omitempty"`
	SourceMode       *string `json:"source_mode,omitempty" jsonschema:"maxmind or custom_url"`
	EditionID        *string `json:"edition_id,omitempty"`
	AccountID        *string `json:"account_id,omitempty"`
	LicenseKey       *string `json:"license_key,omitempty"`
	ClearLicenseKey  bool    `json:"clear_license_key,omitempty"`
	CustomURL        *string `json:"custom_url,omitempty"`
	ChecksumURL      *string `json:"checksum_url,omitempty"`
	ExpectedSHA256   *string `json:"expected_sha256,omitempty"`
	AllowInternalURL *bool   `json:"allow_internal_url,omitempty"`
	IntervalHours    *int    `json:"interval_hours,omitempty"`
}

func (s *Server) registerSecurityCenterMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_security_center_settings",
		"Show global security center, GeoIP, login history, and alert policy settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/security-center/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_security_center_settings",
		"Update global security center, GeoIP MMDB path, alert, and retention policy settings",
		func(in mcpSecCenterSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/security-center/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_login_history",
		"List cross-protocol login history and suspicious/new-device alerts",
		func(in mcpLoginHistoryIn) (string, string, any, error) {
			lim := ""
			if in.Limit > 0 {
				lim = strconv.Itoa(in.Limit)
			}
			alertsOnly := ""
			if in.AlertsOnly {
				alertsOnly = "1"
			}
			return http.MethodGet, "/admin/security-center/login-history" + makeQuery(map[string]string{
				"email":       in.Email,
				"protocol":    in.Protocol,
				"outcome":     in.Outcome,
				"alerts_only": alertsOnly,
				"limit":       lim,
			}), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "revoke_all_user_access",
		"Revoke all webmail sessions, admin sessions, OAuth2 grants, app passwords, and personal MCP tokens for a user",
		func(in mcpRevokeAllAccessIn) (string, string, any, error) {
			return http.MethodPost, "/admin/users/" + url.PathEscape(in.Email) + "/revoke-all-access", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_login_alert_sweep",
		"Send pending new-device/suspicious login alert emails and prune aged login history",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/security-center/sweep", map[string]any{}, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_geoip_update",
		"Show automatic GeoIP MMDB update settings and per-pod update status",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/security-center/geoip", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_geoip_update",
		"Configure automatic GeoIP MMDB updates (MaxMind license key or custom URL with mandatory SHA-256 verification)",
		func(in mcpGeoIPUpdateIn) (string, string, any, error) {
			return http.MethodPut, "/admin/security-center/geoip", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "run_geoip_update",
		"Trigger an immediate SHA-256-verified GeoIP MMDB download and atomic reload on this pod",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodPost, "/admin/security-center/geoip/update", map[string]any{}, nil
		})
}
