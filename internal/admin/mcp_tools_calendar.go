package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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
}
