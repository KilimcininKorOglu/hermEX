package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpStatusPageSettingsIn struct {
	Enabled               *bool   `json:"enabled,omitempty"`
	Title                 *string `json:"title,omitempty"`
	Description           *string `json:"description,omitempty"`
	RefreshSeconds        *int    `json:"refresh_seconds,omitempty"`
	AutoIncidentEnabled   *bool   `json:"auto_incident_enabled,omitempty"`
	AutoIncidentThreshold *int    `json:"auto_incident_threshold,omitempty"`
	IncidentHistoryDays   *int    `json:"incident_history_days,omitempty"`
}

type mcpListStatusIncidentsIn struct {
	Kind     string `json:"kind,omitempty"`
	OpenOnly bool   `json:"open_only,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type mcpStatusIncidentIDIn struct {
	ID int64 `json:"id"`
}

type mcpCreateStatusIncidentIn struct {
	Kind           string   `json:"kind,omitempty"`
	Title          string   `json:"title"`
	Status         string   `json:"status,omitempty"`
	Impact         string   `json:"impact,omitempty"`
	Components     []string `json:"components,omitempty"`
	Message        string   `json:"message,omitempty"`
	ScheduledStart int64    `json:"scheduled_start,omitempty"`
	ScheduledEnd   int64    `json:"scheduled_end,omitempty"`
}

type mcpUpdateStatusIncidentIn struct {
	ID             int64    `json:"id"`
	Title          string   `json:"title,omitempty"`
	Status         string   `json:"status,omitempty"`
	Impact         string   `json:"impact,omitempty"`
	Components     []string `json:"components,omitempty"`
	ScheduledStart int64    `json:"scheduled_start,omitempty"`
	ScheduledEnd   int64    `json:"scheduled_end,omitempty"`
}

type mcpAddStatusIncidentUpdateIn struct {
	ID      int64  `json:"id"`
	Status  string `json:"status,omitempty"`
	Message string `json:"message"`
}

func (s *Server) registerStatusPageMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerStatusPageCoreMCPTools(srv, sess)
	s.registerStatusIncidentMCPTools(srv, sess)
}

func (s *Server) registerStatusPageCoreMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_status_page_settings",
		"Show public /status page settings and auto-incident configuration.",
		func(struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/status-page/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_status_page_settings",
		"Update public /status page settings, refresh interval, and auto-incident thresholds.",
		func(in mcpStatusPageSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/status-page/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_public_status",
		"Return the sanitized public /status snapshot including components, active incidents, and maintenance windows.",
		func(struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/status-page/snapshot", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "refresh_public_status",
		"Probe cluster health targets and refresh cached public /status component states.",
		func(struct{}) (string, string, any, error) {
			return http.MethodPost, "/admin/status-page/refresh", nil, nil
		})
}

func (s *Server) registerStatusIncidentMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_status_incidents",
		"List public status incidents and scheduled maintenance windows.",
		func(in mcpListStatusIncidentsIn) (string, string, any, error) {
			q := url.Values{}
			if k := strings.TrimSpace(in.Kind); k != "" {
				q.Set("kind", k)
			}
			if in.OpenOnly {
				q.Set("open_only", "true")
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/status-page/incidents"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_status_incident",
		"Show one public status incident or scheduled maintenance window with its updates.",
		func(in mcpStatusIncidentIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodGet, fmt.Sprintf("/admin/status-page/incidents/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_status_incident",
		"Create a public incident or scheduled maintenance announcement.",
		func(in mcpCreateStatusIncidentIn) (string, string, any, error) {
			return http.MethodPost, "/admin/status-page/incidents", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_status_incident",
		"Update metadata or schedule of an existing public incident or maintenance window.",
		func(in mcpUpdateStatusIncidentIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPut, fmt.Sprintf("/admin/status-page/incidents/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "add_status_incident_update",
		"Post a progress update and optionally transition status on an incident or maintenance window.",
		func(in mcpAddStatusIncidentUpdateIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodPost, fmt.Sprintf("/admin/status-page/incidents/%d/updates", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_status_incident",
		"Delete a public incident or scheduled maintenance announcement.",
		func(in mcpStatusIncidentIDIn) (string, string, any, error) {
			if in.ID <= 0 {
				return "", "", nil, fmt.Errorf("id must be positive")
			}
			return http.MethodDelete, fmt.Sprintf("/admin/status-page/incidents/%d", in.ID), nil, nil
		})
}
