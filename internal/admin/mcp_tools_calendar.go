package admin

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpHolidayPackListIn struct {
	EnabledOnly bool `json:"enabled_only,omitempty" jsonschema:"List only enabled holiday packs"`
}

type mcpHolidayPackCodeIn struct {
	Code string `json:"code" jsonschema:"Country or regional holiday pack code (e.g. TR, US, DE-BY)"`
}

type mcpHolidayPackUpdateIn struct {
	Code         string `json:"code" jsonschema:"Country or regional holiday pack code"`
	Name         string `json:"name,omitempty" jsonschema:"Updated display name"`
	NativeName   string `json:"native_name,omitempty" jsonschema:"Updated local/native display name"`
	Timezone     string `json:"timezone,omitempty" jsonschema:"IANA timezone identifier"`
	DefaultColor string `json:"default_color,omitempty" jsonschema:"Default hex color (#rrggbb)"`
	Enabled      *bool  `json:"enabled,omitempty" jsonschema:"Enable or disable the holiday pack"`
}

type mcpHolidayPackImportIn struct {
	Code         string `json:"code" jsonschema:"Country or regional holiday pack code (2..16 chars, A-Z/0-9/-)"`
	Name         string `json:"name" jsonschema:"Calendar display name"`
	NativeName   string `json:"native_name,omitempty" jsonschema:"Optional native display name"`
	Timezone     string `json:"timezone,omitempty" jsonschema:"Optional IANA timezone (default UTC)"`
	DefaultColor string `json:"default_color,omitempty" jsonschema:"Optional hex color (#rrggbb)"`
	ICS          string `json:"ics" jsonschema:"RFC 5545 VCALENDAR .ics payload"`
}

type mcpHolidayDomainIDIn struct {
	DomainID int64 `json:"domain_id" jsonschema:"Target domain ID"`
}

type mcpDomainHolidaySetIn struct {
	DomainID int64    `json:"domain_id" jsonschema:"Target domain ID"`
	Codes    []string `json:"codes" jsonschema:"Default holiday pack codes for the domain (empty array clears defaults)"`
}

type mcpCalendarSharingSettingsIn struct {
	SubscriptionsEnabled       *bool   `json:"subscriptions_enabled,omitempty" jsonschema:"Allow users to subscribe to external webcal/ICS feeds"`
	SubscriptionMinRefreshSec  *int    `json:"subscription_min_refresh_sec,omitempty" jsonschema:"Minimum external feed refresh interval in seconds (60..604800)"`
	SubscriptionDefaultRefresh *int    `json:"subscription_default_refresh_sec,omitempty" jsonschema:"Default external feed refresh interval in seconds"`
	SubscriptionMaxBytes       *int    `json:"subscription_max_bytes,omitempty" jsonschema:"Maximum external ICS feed payload size in bytes"`
	SubscriptionMaxPerUser     *int    `json:"subscription_max_per_user,omitempty" jsonschema:"Maximum external subscriptions per user"`
	SubscriptionAllowInternal  *bool   `json:"subscription_allow_internal,omitempty" jsonschema:"Allow internal/private network URLs for subscriptions"`
	PublicSharingEnabled       *bool   `json:"public_sharing_enabled,omitempty" jsonschema:"Allow users to create token-gated public calendar share links"`
	PublicMaxDetailLevel       *string `json:"public_max_detail_level,omitempty" jsonschema:"Maximum detail level allowed: availability, limited, or full"`
	PublicMaxLinksPerUser      *int    `json:"public_max_links_per_user,omitempty" jsonschema:"Maximum public calendar links per user"`
}

type mcpCalendarListIn struct {
	Limit int `json:"limit,omitempty" jsonschema:"Maximum number of rows to return (default 200, max 1000)"`
}

func (s *Server) registerCalendarMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_calendar_sharing_settings", "Show global external calendar subscription and public sharing policy",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/calendar-sharing", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_calendar_sharing_settings", "Update global external calendar subscription and public sharing policy",
		func(in mcpCalendarSharingSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/calendar-sharing", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_calendar_subscriptions", "List external webcal/ICS calendar subscriptions across users",
		func(in mcpCalendarListIn) (string, string, any, error) {
			path := "/admin/calendar/subscriptions"
			if in.Limit > 0 {
				path = fmt.Sprintf("%s?limit=%d", path, in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_calendar_subscription", "Delete an external calendar subscription by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/calendar/subscriptions/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_calendar_public_links", "List token-based public calendar share links without exposing full tokens",
		func(in mcpCalendarListIn) (string, string, any, error) {
			path := "/admin/calendar/public-links"
			if in.Limit > 0 {
				path = fmt.Sprintf("%s?limit=%d", path, in.Limit)
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "revoke_calendar_public_link", "Revoke and delete a public calendar share link by ID",
		func(in mcpIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/calendar/public-links/%d", in.ID), nil, nil
		})
	s.registerHolidayMCPTools(srv, sess)
}

func (s *Server) registerHolidayMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_holiday_packs", "List built-in and custom country public holiday packs",
		func(in mcpHolidayPackListIn) (string, string, any, error) {
			path := "/admin/holiday-packs"
			if in.EnabledOnly {
				path += "?enabled=1"
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_holiday_pack_status", "Enable, disable, or update metadata for a public holiday pack",
		func(in mcpHolidayPackUpdateIn) (string, string, any, error) {
			if in.Code == "" {
				return "", "", nil, fmt.Errorf("code is required")
			}
			return http.MethodPut, "/admin/holiday-packs/" + url.PathEscape(in.Code), buildHolidayPackPatchBody(in), nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "import_holiday_pack", "Import or replace a custom .ics public holiday pack",
		func(in mcpHolidayPackImportIn) (string, string, any, error) {
			return http.MethodPost, "/admin/holiday-packs/import", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "export_holiday_pack_ics", "Export a public holiday pack as RFC 5545 .ics text",
		func(in mcpHolidayPackCodeIn) (string, string, any, error) {
			if in.Code == "" {
				return "", "", nil, fmt.Errorf("code is required")
			}
			return http.MethodGet, "/admin/holiday-packs/" + url.PathEscape(in.Code) + "/ics", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_holiday_pack", "Delete a custom public holiday pack (built-in packs must be disabled)",
		func(in mcpHolidayPackCodeIn) (string, string, any, error) {
			if in.Code == "" {
				return "", "", nil, fmt.Errorf("code is required")
			}
			return http.MethodDelete, "/admin/holiday-packs/" + url.PathEscape(in.Code), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_domain_holiday_packs", "Show default public holiday packs assigned to a domain",
		func(in mcpHolidayDomainIDIn) (string, string, any, error) {
			if in.DomainID <= 0 {
				return "", "", nil, fmt.Errorf("domain_id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/domains/%d/holiday-packs", in.DomainID), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "set_domain_holiday_packs", "Replace default public holiday packs assigned to a domain",
		func(in mcpDomainHolidaySetIn) (string, string, any, error) {
			if in.DomainID <= 0 {
				return "", "", nil, fmt.Errorf("domain_id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/domains/%d/holiday-packs", in.DomainID), map[string]any{"codes": in.Codes}, nil
		})
}

func buildHolidayPackPatchBody(in mcpHolidayPackUpdateIn) map[string]any {
	body := map[string]any{}
	if in.Name != "" {
		body["name"] = in.Name
	}
	if in.NativeName != "" {
		body["native_name"] = in.NativeName
	}
	if in.Timezone != "" {
		body["timezone"] = in.Timezone
	}
	if in.DefaultColor != "" {
		body["default_color"] = in.DefaultColor
	}
	if in.Enabled != nil {
		body["enabled"] = *in.Enabled
	}
	return body
}
