package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSensitivitySettingsIn struct {
	Enabled            *bool   `json:"enabled,omitempty"`
	RequireLabel       *bool   `json:"require_label,omitempty"`
	DefaultLabelID     *string `json:"default_label_id,omitempty"`
	AutoEncryptEnabled *bool   `json:"auto_encrypt_enabled,omitempty"`
}

type mcpCreateSensitivityLabelIn struct {
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	Level            int    `json:"level"`
	Color            string `json:"color,omitempty"`
	MAPISensitivity  int    `json:"mapi_sensitivity,omitempty"`
	IRMTemplateUUID  string `json:"irm_template_uuid,omitempty"`
	AutoEncryptMode  string `json:"auto_encrypt_mode,omitempty"`
	WatermarkEnabled bool   `json:"watermark_enabled,omitempty"`
	WatermarkText    string `json:"watermark_text,omitempty"`
	ExternalPolicy   string `json:"external_policy,omitempty"`
	Enabled          *bool  `json:"enabled,omitempty"`
	SortOrder        int    `json:"sort_order,omitempty"`
}

type mcpUpdateSensitivityLabelIn struct {
	ID               int64   `json:"id"`
	Name             *string `json:"name,omitempty"`
	Description      *string `json:"description,omitempty"`
	Level            *int    `json:"level,omitempty"`
	Color            *string `json:"color,omitempty"`
	MAPISensitivity  *int    `json:"mapi_sensitivity,omitempty"`
	IRMTemplateUUID  *string `json:"irm_template_uuid,omitempty"`
	AutoEncryptMode  *string `json:"auto_encrypt_mode,omitempty"`
	WatermarkEnabled *bool   `json:"watermark_enabled,omitempty"`
	WatermarkText    *string `json:"watermark_text,omitempty"`
	ExternalPolicy   *string `json:"external_policy,omitempty"`
	Enabled          *bool   `json:"enabled,omitempty"`
	SortOrder        *int    `json:"sort_order,omitempty"`
}

func (s *Server) registerSensitivityMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_sensitivity_settings",
		"Show global enterprise sensitivity label settings",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sensitivity-labels/settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_sensitivity_settings",
		"Update global enterprise sensitivity label settings",
		func(in mcpSensitivitySettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sensitivity-labels/settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_sensitivity_labels",
		"List all enterprise sensitivity labels",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sensitivity-labels", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_sensitivity_label",
		"Create a custom enterprise sensitivity label",
		func(in mcpCreateSensitivityLabelIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sensitivity-labels", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_sensitivity_label",
		"Update an enterprise sensitivity label by numeric ID",
		func(in mcpUpdateSensitivityLabelIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sensitivity-labels/" + strconv.FormatInt(in.ID, 10), in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_sensitivity_label",
		"Delete a non-builtin enterprise sensitivity label by numeric ID",
		func(in mcpDeleteIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/sensitivity-labels/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
}
