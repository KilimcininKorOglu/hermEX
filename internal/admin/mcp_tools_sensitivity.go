package admin

import (
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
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
	s.registerSensitivityAutoLabelMCPTools(srv, sess)
}

type mcpAutoLabelRuleIn struct {
	Name           string                       `json:"name"`
	ScopeType      string                       `json:"scope_type,omitempty"`
	ScopeID        int64                        `json:"scope_id,omitempty"`
	Priority       int                          `json:"priority,omitempty"`
	Enabled        bool                         `json:"enabled"`
	Direction      string                       `json:"direction,omitempty"`
	Mode           string                       `json:"mode,omitempty"`
	LabelUUID      string                       `json:"label_uuid"`
	Detectors      directory.AutoLabelDetectors `json:"detectors"`
	Exceptions     directory.DLPExceptions      `json:"exceptions,omitempty"`
	AllowDowngrade bool                         `json:"allow_downgrade,omitempty"`
	OverrideManual bool                         `json:"override_manual,omitempty"`
	StopProcessing bool                         `json:"stop_processing,omitempty"`
	PolicyTip      string                       `json:"policy_tip,omitempty"`
	NotifyUser     bool                         `json:"notify_user,omitempty"`
}

type mcpUpdateAutoLabelRuleIn struct {
	ID int64 `json:"id"`
	mcpAutoLabelRuleIn
}

type mcpTestAutoLabelRulesIn struct {
	Sender        string   `json:"sender"`
	Recipients    []string `json:"recipients,omitempty"`
	Subject       string   `json:"subject,omitempty"`
	Body          string   `json:"body,omitempty"`
	ManualLabelID string   `json:"manual_label_id,omitempty"`
	Direction     string   `json:"direction,omitempty"`
	Raw           string   `json:"raw,omitempty"`
}

func (s *Server) registerSensitivityAutoLabelMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierDomainRead, false, "list_sensitivity_auto_rules",
		"List automatic sensitivity label classification rules",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sensitivity-labels/auto-rules", nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "show_sensitivity_auto_rule",
		"Show one automatic sensitivity label rule by ID",
		func(in mcpDeleteIDIn) (string, string, any, error) {
			return http.MethodGet, "/admin/sensitivity-labels/auto-rules/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "create_sensitivity_auto_rule",
		"Create an automatic sensitivity label rule",
		func(in mcpAutoLabelRuleIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sensitivity-labels/auto-rules", in, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "update_sensitivity_auto_rule",
		"Update an automatic sensitivity label rule by ID",
		func(in mcpUpdateAutoLabelRuleIn) (string, string, any, error) {
			return http.MethodPut, "/admin/sensitivity-labels/auto-rules/" + strconv.FormatInt(in.ID, 10), in.mcpAutoLabelRuleIn, nil
		})
	apiCallTool(s, srv, sess, tierDomainWrite, true, "delete_sensitivity_auto_rule",
		"Delete an automatic sensitivity label rule by ID",
		func(in mcpDeleteIDIn) (string, string, any, error) {
			return http.MethodDelete, "/admin/sensitivity-labels/auto-rules/" + strconv.FormatInt(in.ID, 10), nil, nil
		})
	apiCallTool(s, srv, sess, tierDomainRead, false, "test_sensitivity_auto_rules",
		"Dry-run automatic sensitivity label rules against a sample message",
		func(in mcpTestAutoLabelRulesIn) (string, string, any, error) {
			return http.MethodPost, "/admin/sensitivity-labels/auto-rules/test", in, nil
		})
}
