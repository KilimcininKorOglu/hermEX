package admin

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpRoomKioskSettingsIn struct {
	Enabled                  *bool   `json:"enabled,omitempty"`
	DefaultCheckinOpenMin    *int    `json:"default_checkin_open_min,omitempty"`
	DefaultAutoReleaseMin    *int    `json:"default_auto_release_min,omitempty"`
	DefaultHidePrivate       *bool   `json:"default_hide_private,omitempty"`
	DefaultBookNowMaxMin     *int    `json:"default_book_now_max_min,omitempty"`
	AllowServiceRequests     *bool   `json:"allow_service_requests,omitempty"`
	NotifyOrganizerOnRelease *bool   `json:"notify_organizer_on_release,omitempty"`
	CateringNotifyEmail      *string `json:"catering_notify_email,omitempty"`
}

type mcpRoomEmailIn struct {
	Email string `json:"email"`
}

type mcpSetRoomKioskIn struct {
	Email                    string   `json:"email"`
	Slug                     string   `json:"slug,omitempty"`
	KioskEnabled             *bool    `json:"kiosk_enabled,omitempty"`
	PIN                      *string  `json:"pin,omitempty"`
	ClearPIN                 bool     `json:"clear_pin,omitempty"`
	LocationLabel            *string  `json:"location_label,omitempty"`
	Floor                    *string  `json:"floor,omitempty"`
	Building                 *string  `json:"building,omitempty"`
	BuiltInAmenities         []string `json:"built_in_amenities,omitempty"`
	LinkedEquipment          []string `json:"linked_equipment,omitempty"`
	CheckinRequired          *bool    `json:"checkin_required,omitempty"`
	CheckinOpenMinutes       *int     `json:"checkin_open_minutes,omitempty"`
	AutoReleaseMinutes       *int     `json:"auto_release_minutes,omitempty"`
	HidePrivateSubjects      *bool    `json:"hide_private_subjects,omitempty"`
	BookNowMaxMinutes        *int     `json:"book_now_max_minutes,omitempty"`
	NotifyOrganizerOnRelease *bool    `json:"notify_organizer_on_release,omitempty"`
	CateringNotifyEmail      *string  `json:"catering_notify_email,omitempty"`
}

type mcpCreateCateringItemIn struct {
	Name               string `json:"name"`
	Category           string `json:"category,omitempty"`
	Unit               string `json:"unit,omitempty"`
	Description        string `json:"description,omitempty"`
	DefaultNotifyEmail string `json:"default_notify_email,omitempty"`
	Active             bool   `json:"active"`
	SortOrder          int    `json:"sort_order,omitempty"`
}

type mcpListRoomRequestsIn struct {
	Room      string `json:"room,omitempty"`
	Requester string `json:"requester,omitempty"`
	Status    string `json:"status,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type mcpSetRoomRequestStatusIn struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

type mcpListRoomCheckinsIn struct {
	Room  string `json:"room,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

func (s *Server) registerRoomKioskMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerRoomKioskPolicyMCP(srv, sess)
	s.registerRoomKioskConfigMCP(srv, sess)
	s.registerRoomCateringMCP(srv, sess)
}

func (s *Server) registerRoomKioskPolicyMCP(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_room_kiosk_settings",
		"Show global meeting room kiosk and service policy settings",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/room-kiosk-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_room_kiosk_settings",
		"Update global meeting room kiosk and service policy settings",
		func(in mcpRoomKioskSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/room-kiosk-settings", in, nil
		})
}

func (s *Server) registerRoomKioskConfigMCP(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_room_kiosks",
		"List all configured meeting room kiosks",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/room-kiosks", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_room_kiosk",
		"Show one meeting room kiosk configuration",
		func(in mcpRoomEmailIn) (string, string, any, error) {
			return http.MethodGet, "/admin/room-kiosks/" + url.PathEscape(in.Email), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_room_kiosk",
		"Configure kiosk display, PIN, check-in/auto-release timing, amenities, and linked equipment for a room",
		func(in mcpSetRoomKioskIn) (string, string, any, error) {
			return http.MethodPut, "/admin/room-kiosks/" + url.PathEscape(in.Email), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "rotate_room_kiosk_token",
		"Rotate the pairing token for a room kiosk tablet and revoke old cookies",
		func(in mcpRoomEmailIn) (string, string, any, error) {
			return http.MethodPost, "/admin/room-kiosks/" + url.PathEscape(in.Email) + "/rotate-token", nil, nil
		})
}

func (s *Server) registerRoomCateringMCP(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_catering_items",
		"List catering catalog items",
		func(_ mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/catering-items", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_catering_item",
		"Create a catering catalog item",
		func(in mcpCreateCateringItemIn) (string, string, any, error) {
			return http.MethodPost, "/admin/catering-items", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_catering_item",
		"Delete a catering catalog item",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/catering-items/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_room_service_requests",
		"List catering and equipment service requests",
		func(in mcpListRoomRequestsIn) (string, string, any, error) {
			lim := ""
			if in.Limit > 0 {
				lim = strconv.Itoa(in.Limit)
			}
			return http.MethodGet, "/admin/room-service-requests" + makeQuery(map[string]string{
				"room": in.Room, "requester": in.Requester, "status": in.Status, "limit": lim,
			}), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_room_service_request_status",
		"Update status of a room service request",
		func(in mcpSetRoomRequestStatusIn) (string, string, any, error) {
			return http.MethodPut, "/admin/room-service-requests/" + strconv.FormatInt(in.ID, 10) + "/status", map[string]string{"status": in.Status}, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_room_checkins",
		"List recent room kiosk check-in and auto-release events",
		func(in mcpListRoomCheckinsIn) (string, string, any, error) {
			lim := ""
			if in.Limit > 0 {
				lim = strconv.Itoa(in.Limit)
			}
			return http.MethodGet, "/admin/room-checkins" + makeQuery(map[string]string{"room": in.Room, "limit": lim}), nil, nil
		})
}
