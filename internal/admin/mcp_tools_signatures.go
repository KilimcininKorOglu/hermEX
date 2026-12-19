package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpSignatureTemplateIn struct {
	ID               int64    `json:"id,omitempty" jsonschema:"Template ID (required for update)"`
	Name             string   `json:"name" jsonschema:"Display name for the signature template"`
	ScopeType        string   `json:"scope_type,omitempty" jsonschema:"Scope tier: global, org, or domain"`
	ScopeID          int64    `json:"scope_id,omitempty" jsonschema:"Organization or domain ID (0 for global)"`
	Priority         int      `json:"priority,omitempty" jsonschema:"Lower numbers win"`
	Enabled          bool     `json:"enabled,omitempty" jsonschema:"Enable this template"`
	Direction        string   `json:"direction,omitempty" jsonschema:"all, external, or internal"`
	Departments      []string `json:"departments,omitempty" jsonschema:"Optional department filter list"`
	Groups           []string `json:"groups,omitempty" jsonschema:"Optional distribution group filter list"`
	Senders          []string `json:"senders,omitempty" jsonschema:"Optional sender email filter list"`
	HTMLTemplate     string   `json:"html_template,omitempty" jsonschema:"HTML template with {name}, {title}, {department}, {office}, {phone}, {photo} placeholders"`
	TextTemplate     string   `json:"text_template,omitempty" jsonschema:"Optional plain-text template"`
	SuppressPersonal bool     `json:"suppress_personal,omitempty" jsonschema:"Suppress personal signature in Webmail compose"`
	FallbackAction   string   `json:"fallback_action,omitempty" jsonschema:"Protected message fallback: ignore, wrap, or reject"`
}

type mcpCampaignBannerIn struct {
	ID             int64    `json:"id,omitempty" jsonschema:"Banner ID (required for update)"`
	Name           string   `json:"name" jsonschema:"Display name for the campaign banner"`
	ScopeType      string   `json:"scope_type,omitempty" jsonschema:"Scope tier: global, org, or domain"`
	ScopeID        int64    `json:"scope_id,omitempty" jsonschema:"Organization or domain ID (0 for global)"`
	Priority       int      `json:"priority,omitempty" jsonschema:"Display order priority"`
	Enabled        bool     `json:"enabled,omitempty" jsonschema:"Enable this banner"`
	Direction      string   `json:"direction,omitempty" jsonschema:"all, external, or internal"`
	Position       string   `json:"position,omitempty" jsonschema:"below_signature, above_signature, or top_of_message"`
	StartsAt       int64    `json:"starts_at,omitempty" jsonschema:"Optional start Unix timestamp"`
	EndsAt         int64    `json:"ends_at,omitempty" jsonschema:"Optional end Unix timestamp"`
	Departments    []string `json:"departments,omitempty" jsonschema:"Optional department filter list"`
	Groups         []string `json:"groups,omitempty" jsonschema:"Optional distribution group filter list"`
	Senders        []string `json:"senders,omitempty" jsonschema:"Optional sender email filter list"`
	HTMLTemplate   string   `json:"html_template,omitempty" jsonschema:"Optional HTML banner template"`
	TextTemplate   string   `json:"text_template,omitempty" jsonschema:"Optional plain-text banner template"`
	LinkURL        string   `json:"link_url,omitempty" jsonschema:"Optional http/https link URL"`
	ImageURL       string   `json:"image_url,omitempty" jsonschema:"Optional http/https image URL"`
	AltText        string   `json:"alt_text,omitempty" jsonschema:"Optional banner alt text"`
	FallbackAction string   `json:"fallback_action,omitempty" jsonschema:"Protected message fallback: ignore, wrap, or reject"`
}

func (s *Server) registerSignatureMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerSignatureTemplateMCPTools(srv, sess)
	s.registerCampaignBannerMCPTools(srv, sess)
	s.registerSignatureAndMergeMCPTools(srv, sess)
}

func (s *Server) registerSignatureTemplateMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "list_signature_templates",
		"List central HTML signature templates visible to caller scope.",
		func(in struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/signature-templates", nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "show_signature_template",
		"Show one central signature template by ID.",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/signature-templates/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "create_signature_template",
		"Create a central HTML signature template with dynamic GAL variables.",
		func(in mcpSignatureTemplateIn) (string, string, any, error) {
			return http.MethodPost, "/admin/signature-templates", in, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "update_signature_template",
		"Update an existing central signature template by ID.",
		func(in mcpSignatureTemplateIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/signature-templates/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "delete_signature_template",
		"Delete a central signature template by ID.",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/signature-templates/%d", in.ID), nil, nil
		})
}

func (s *Server) registerCampaignBannerMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "list_campaign_banners",
		"List date-windowed campaign banners visible to caller scope.",
		func(in struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/campaign-banners", nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "show_campaign_banner",
		"Show one campaign banner by ID.",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodGet, fmt.Sprintf("/admin/campaign-banners/%d", in.ID), nil, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "create_campaign_banner",
		"Create a date-windowed campaign banner for outgoing email.",
		func(in mcpCampaignBannerIn) (string, string, any, error) {
			return http.MethodPost, "/admin/campaign-banners", in, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "update_campaign_banner",
		"Update an existing campaign banner by ID.",
		func(in mcpCampaignBannerIn) (string, string, any, error) {
			return http.MethodPut, fmt.Sprintf("/admin/campaign-banners/%d", in.ID), in, nil
		})
	apiCallTool(s, srv, sess, tierOrgOrDomainWrite, true, "delete_campaign_banner",
		"Delete a campaign banner by ID.",
		func(in mcpIDIn) (string, string, any, error) {
			return http.MethodDelete, fmt.Sprintf("/admin/campaign-banners/%d", in.ID), nil, nil
		})
}

func (s *Server) registerSignatureAndMergeMCPTools(srv *mcp.Server, sess mcpSession) {
	apiCallTool(s, srv, sess, tierOrgOrDomainRead, false, "preview_central_signature",
		"Preview the resolved central signature and active campaign banners for a sender and direction.",
		func(in signaturePreviewReq) (string, string, any, error) {
			return http.MethodPost, "/admin/signatures/preview", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "show_mail_merge_settings",
		"Show global Webmail Mail Merge limits and policy settings.",
		func(in struct{}) (string, string, any, error) {
			return http.MethodGet, "/admin/mail-merge-settings", nil, nil
		})
	apiCallTool(s, srv, sess, tierSystemWrite, true, "set_mail_merge_settings",
		"Update global Webmail Mail Merge limits and policy settings.",
		func(in mailMergeSettingsPatch) (string, string, any, error) {
			return http.MethodPut, "/admin/mail-merge-settings", in, nil
		})
	apiCallTool(s, srv, sess, tierSystemRead, false, "list_mail_merge_jobs",
		"List recent Webmail Mail Merge batch jobs.",
		func(in mcpMailMergeJobsIn) (string, string, any, error) {
			q := url.Values{}
			if in.User != "" {
				q.Set("user", in.User)
			}
			if in.Status != "" {
				q.Set("status", in.Status)
			}
			if in.Limit > 0 {
				q.Set("limit", strconv.Itoa(in.Limit))
			}
			path := "/admin/mail-merge/jobs"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			return http.MethodGet, path, nil, nil
		})
}

type mcpMailMergeJobsIn struct {
	User   string `json:"user,omitempty" jsonschema:"Optional user email filter"`
	Status string `json:"status,omitempty" jsonschema:"Optional job status filter"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum rows to return"`
}
