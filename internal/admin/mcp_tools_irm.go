package admin

import (
	"fmt"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpIRMSettingsIn struct {
	Enabled             *bool   `json:"enabled,omitempty"`
	ExternalPolicy      *string `json:"external_policy,omitempty"`
	EnforceIMAPPOP3JMAP *bool   `json:"enforce_imap_pop3_jmap,omitempty"`
	WatermarkEnabled    *bool   `json:"watermark_enabled,omitempty"`
	WatermarkText       *string `json:"watermark_text,omitempty"`
	WatermarkOpacity    *int    `json:"watermark_opacity,omitempty"`
}

type mcpIRMTemplateIn struct {
	TemplateUUID              string `json:"template_uuid,omitempty"`
	Name                      string `json:"name"`
	Description               string `json:"description,omitempty"`
	EditAllowed               bool   `json:"edit_allowed,omitempty"`
	ReplyAllowed              bool   `json:"reply_allowed,omitempty"`
	ReplyAllAllowed           bool   `json:"reply_all_allowed,omitempty"`
	ForwardAllowed            bool   `json:"forward_allowed,omitempty"`
	ModifyRecipientsAllowed   bool   `json:"modify_recipients_allowed,omitempty"`
	ExtractAllowed            bool   `json:"extract_allowed,omitempty"`
	PrintAllowed              bool   `json:"print_allowed,omitempty"`
	ExportAllowed             bool   `json:"export_allowed,omitempty"`
	ProgrammaticAccessAllowed bool   `json:"programmatic_access_allowed,omitempty"`
	ContentExpiryDays         int    `json:"content_expiry_days,omitempty"`
	WatermarkEnabled          *bool  `json:"watermark_enabled,omitempty"`
	WatermarkText             string `json:"watermark_text,omitempty"`
	Enabled                   bool   `json:"enabled,omitempty"`
}

type mcpUpdateIRMTemplateIn struct {
	ID int64 `json:"id"`
	mcpIRMTemplateIn
}

func (s *Server) registerIRMTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_irm_settings", "Show global IRM enablement state",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/irm-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_irm_settings", "Configure global IRM enforcement, external delivery policy, classic-protocol protection, and dynamic watermark settings",
		func(in mcpIRMSettingsIn) (string, string, any, error) {
			return http.MethodPut, "/admin/irm-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_irm_templates", "List all configured IRM policy templates",
		func(mcpEmptyIn) (string, string, any, error) {
			return http.MethodGet, "/admin/irm-templates", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "create_irm_template", "Create a new IRM policy template",
		func(in mcpIRMTemplateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/irm-templates", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "update_irm_template", "Update an existing IRM policy template",
		func(in mcpUpdateIRMTemplateIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/irm-templates/%d", in.ID), in.mcpIRMTemplateIn, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "delete_irm_template", "Delete an IRM policy template by id",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/irm-templates/%d", in.ID), nil, nil
		})
}
