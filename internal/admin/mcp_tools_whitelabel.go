package admin

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"hermex/internal/directory"
	"hermex/internal/systpl"
)

type mcpOrgBrandingIn struct {
	OrgID                int64  `json:"org_id"`
	AppName              string `json:"app_name,omitempty"`
	LogoURL              string `json:"logo_url,omitempty"`
	FaviconURL           string `json:"favicon_url,omitempty"`
	LoginBgURL           string `json:"login_bg_url,omitempty"`
	LoginBgColor         string `json:"login_bg_color,omitempty"`
	PrimaryColor         string `json:"primary_color,omitempty"`
	AccentColor          string `json:"accent_color,omitempty"`
	BackgroundColor      string `json:"background_color,omitempty"`
	SurfaceColor         string `json:"surface_color,omitempty"`
	TextColor            string `json:"text_color,omitempty"`
	SidebarColor         string `json:"sidebar_color,omitempty"`
	BorderColor          string `json:"border_color,omitempty"`
	MutedColor           string `json:"muted_color,omitempty"`
	SidebarTextColor     string `json:"sidebar_text_color,omitempty"`
	InputColor           string `json:"input_color,omitempty"`
	ButtonTextColor      string `json:"button_text_color,omitempty"`
	RingColor            string `json:"ring_color,omitempty"`
	LoginCardColor       string `json:"login_card_color,omitempty"`
	DarkPrimaryColor     string `json:"dark_primary_color,omitempty"`
	DarkBackgroundColor  string `json:"dark_background_color,omitempty"`
	DarkSurfaceColor     string `json:"dark_surface_color,omitempty"`
	DarkTextColor        string `json:"dark_text_color,omitempty"`
	DarkBorderColor      string `json:"dark_border_color,omitempty"`
	DarkMutedColor       string `json:"dark_muted_color,omitempty"`
	DarkSidebarColor     string `json:"dark_sidebar_color,omitempty"`
	DarkSidebarTextColor string `json:"dark_sidebar_text_color,omitempty"`
	DarkInputColor       string `json:"dark_input_color,omitempty"`
	DarkButtonTextColor  string `json:"dark_button_text_color,omitempty"`
	DarkRingColor        string `json:"dark_ring_color,omitempty"`
	DarkLoginCardColor   string `json:"dark_login_card_color,omitempty"`
	BorderRadius         string `json:"border_radius,omitempty"`
	FontFamily           string `json:"font_family,omitempty"`
	LoginCardRadius      string `json:"login_card_radius,omitempty"`
	LoginCardShadow      string `json:"login_card_shadow,omitempty"`
	ButtonStyle          string `json:"button_style,omitempty"`
	LogoAlign            string `json:"logo_align,omitempty"`
	LoginLayout          string `json:"login_layout,omitempty"`
	LogoSize             string `json:"logo_size,omitempty"`
	SidebarLogoMode      string `json:"sidebar_logo_mode,omitempty"`
	FooterText           string `json:"footer_text,omitempty"`
	PrivacyURL           string `json:"privacy_url,omitempty"`
	TermsURL             string `json:"terms_url,omitempty"`
	SupportURL           string `json:"support_url,omitempty"`
	LegalNotice          string `json:"legal_notice,omitempty"`
}

type mcpBrandingThemeTargetIn struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
}

type mcpSetBrandingDraftIn struct {
	ScopeType            string `json:"scope_type"`
	ScopeID              int64  `json:"scope_id"`
	AppName              string `json:"app_name,omitempty"`
	LogoURL              string `json:"logo_url,omitempty"`
	FaviconURL           string `json:"favicon_url,omitempty"`
	LoginBgURL           string `json:"login_bg_url,omitempty"`
	LoginBgColor         string `json:"login_bg_color,omitempty"`
	PrimaryColor         string `json:"primary_color,omitempty"`
	AccentColor          string `json:"accent_color,omitempty"`
	BackgroundColor      string `json:"background_color,omitempty"`
	SurfaceColor         string `json:"surface_color,omitempty"`
	TextColor            string `json:"text_color,omitempty"`
	SidebarColor         string `json:"sidebar_color,omitempty"`
	BorderColor          string `json:"border_color,omitempty"`
	MutedColor           string `json:"muted_color,omitempty"`
	SidebarTextColor     string `json:"sidebar_text_color,omitempty"`
	InputColor           string `json:"input_color,omitempty"`
	ButtonTextColor      string `json:"button_text_color,omitempty"`
	RingColor            string `json:"ring_color,omitempty"`
	LoginCardColor       string `json:"login_card_color,omitempty"`
	DarkPrimaryColor     string `json:"dark_primary_color,omitempty"`
	DarkBackgroundColor  string `json:"dark_background_color,omitempty"`
	DarkSurfaceColor     string `json:"dark_surface_color,omitempty"`
	DarkTextColor        string `json:"dark_text_color,omitempty"`
	DarkBorderColor      string `json:"dark_border_color,omitempty"`
	DarkMutedColor       string `json:"dark_muted_color,omitempty"`
	DarkSidebarColor     string `json:"dark_sidebar_color,omitempty"`
	DarkSidebarTextColor string `json:"dark_sidebar_text_color,omitempty"`
	DarkInputColor       string `json:"dark_input_color,omitempty"`
	DarkButtonTextColor  string `json:"dark_button_text_color,omitempty"`
	DarkRingColor        string `json:"dark_ring_color,omitempty"`
	DarkLoginCardColor   string `json:"dark_login_card_color,omitempty"`
	BorderRadius         string `json:"border_radius,omitempty"`
	FontFamily           string `json:"font_family,omitempty"`
	LoginCardRadius      string `json:"login_card_radius,omitempty"`
	LoginCardShadow      string `json:"login_card_shadow,omitempty"`
	ButtonStyle          string `json:"button_style,omitempty"`
	LogoAlign            string `json:"logo_align,omitempty"`
	LoginLayout          string `json:"login_layout,omitempty"`
	LogoSize             string `json:"logo_size,omitempty"`
	SidebarLogoMode      string `json:"sidebar_logo_mode,omitempty"`
	FooterText           string `json:"footer_text,omitempty"`
	PrivacyURL           string `json:"privacy_url,omitempty"`
	TermsURL             string `json:"terms_url,omitempty"`
	SupportURL           string `json:"support_url,omitempty"`
	LegalNotice          string `json:"legal_notice,omitempty"`
}

type mcpOrgIDOnlyIn struct {
	OrgID int64 `json:"org_id"`
}

type mcpBrandingAssetUploadIn struct {
	ScopeType  string `json:"scope_type"`
	ScopeID    int64  `json:"scope_id"`
	Kind       string `json:"kind"`
	DataBase64 string `json:"data_base64"`
}

type mcpBrandingAssetKeyIn struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
	Kind      string `json:"kind"`
}

type mcpListBrandingAssetsIn struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
}

type mcpSystemEmailSettingsIn struct {
	WelcomeAutoSend            bool   `json:"welcome_auto_send"`
	QuotaWarnEnabled           bool   `json:"quota_warn_enabled"`
	QuotaWarnThresholdPct      int    `json:"quota_warn_threshold_pct,omitempty"`
	QuotaWarnThresholds        []int  `json:"quota_warn_thresholds,omitempty"`
	QuotaWarnCooldownHours     int    `json:"quota_warn_cooldown_hours"`
	QuotaWarnIntervalMinutes   int    `json:"quota_warn_interval_minutes"`
	QuotaWarnNotifyAdmin       bool   `json:"quota_warn_notify_admin,omitempty"`
	QuotaWarnAdminThresholdPct int    `json:"quota_warn_admin_threshold_pct,omitempty"`
	QuotaWarnAdminEmail        string `json:"quota_warn_admin_email,omitempty"`
}

type mcpListSystemTemplatesIn struct {
	ScopeType string `json:"scope_type,omitempty"`
	ScopeID   int64  `json:"scope_id,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Lang      string `json:"lang,omitempty"`
}

type mcpSystemTemplateKeyIn struct {
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
	Kind      string `json:"kind"`
	Lang      string `json:"lang,omitempty"`
}

type mcpSetSystemTemplateIn struct {
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	Kind            string `json:"kind"`
	Lang            string `json:"lang,omitempty"`
	Enabled         bool   `json:"enabled"`
	SubjectTemplate string `json:"subject_template,omitempty"`
	HTMLTemplate    string `json:"html_template,omitempty"`
	TextTemplate    string `json:"text_template,omitempty"`
}

type mcpPreviewSystemTemplateIn struct {
	Domain          string `json:"domain,omitempty"`
	Kind            string `json:"kind"`
	Lang            string `json:"lang,omitempty"`
	SubjectTemplate string `json:"subject_template,omitempty"`
	HTMLTemplate    string `json:"html_template,omitempty"`
	TextTemplate    string `json:"text_template,omitempty"`
}

func (s *Server) registerWhiteLabelMCPTools(srv *mcp.Server, sess mcpSession) {
	s.registerOrgBrandingMCPTools(srv, sess)
	s.registerBrandingThemeMCPTools(srv, sess)
	s.registerSystemEmailTemplateMCPTools(srv, sess)
}

func brandingFromOrgMCP(in mcpOrgBrandingIn) directory.DomainBranding {
	return directory.DomainBranding{
		AppName: in.AppName, LogoURL: in.LogoURL, FaviconURL: in.FaviconURL,
		LoginBgURL: in.LoginBgURL, LoginBgColor: in.LoginBgColor,
		PrimaryColor: in.PrimaryColor, AccentColor: in.AccentColor,
		BackgroundColor: in.BackgroundColor, SurfaceColor: in.SurfaceColor,
		TextColor: in.TextColor, SidebarColor: in.SidebarColor,
		BorderColor: in.BorderColor, MutedColor: in.MutedColor,
		SidebarTextColor: in.SidebarTextColor, InputColor: in.InputColor,
		ButtonTextColor: in.ButtonTextColor, RingColor: in.RingColor,
		LoginCardColor: in.LoginCardColor, DarkPrimaryColor: in.DarkPrimaryColor,
		DarkBackgroundColor: in.DarkBackgroundColor, DarkSurfaceColor: in.DarkSurfaceColor,
		DarkTextColor: in.DarkTextColor, DarkBorderColor: in.DarkBorderColor,
		DarkMutedColor: in.DarkMutedColor, DarkSidebarColor: in.DarkSidebarColor,
		DarkSidebarTextColor: in.DarkSidebarTextColor, DarkInputColor: in.DarkInputColor,
		DarkButtonTextColor: in.DarkButtonTextColor, DarkRingColor: in.DarkRingColor,
		DarkLoginCardColor: in.DarkLoginCardColor, BorderRadius: in.BorderRadius,
		FontFamily: in.FontFamily, LoginCardRadius: in.LoginCardRadius,
		LoginCardShadow: in.LoginCardShadow, ButtonStyle: in.ButtonStyle,
		LogoAlign: in.LogoAlign, LoginLayout: in.LoginLayout,
		LogoSize: in.LogoSize, SidebarLogoMode: in.SidebarLogoMode,
		FooterText: in.FooterText, PrivacyURL: in.PrivacyURL,
		TermsURL: in.TermsURL, SupportURL: in.SupportURL, LegalNotice: in.LegalNotice,
	}
}

func brandingFromDraftMCP(in mcpSetBrandingDraftIn) directory.DomainBranding {
	return directory.DomainBranding{
		AppName: in.AppName, LogoURL: in.LogoURL, FaviconURL: in.FaviconURL,
		LoginBgURL: in.LoginBgURL, LoginBgColor: in.LoginBgColor,
		PrimaryColor: in.PrimaryColor, AccentColor: in.AccentColor,
		BackgroundColor: in.BackgroundColor, SurfaceColor: in.SurfaceColor,
		TextColor: in.TextColor, SidebarColor: in.SidebarColor,
		BorderColor: in.BorderColor, MutedColor: in.MutedColor,
		SidebarTextColor: in.SidebarTextColor, InputColor: in.InputColor,
		ButtonTextColor: in.ButtonTextColor, RingColor: in.RingColor,
		LoginCardColor: in.LoginCardColor, DarkPrimaryColor: in.DarkPrimaryColor,
		DarkBackgroundColor: in.DarkBackgroundColor, DarkSurfaceColor: in.DarkSurfaceColor,
		DarkTextColor: in.DarkTextColor, DarkBorderColor: in.DarkBorderColor,
		DarkMutedColor: in.DarkMutedColor, DarkSidebarColor: in.DarkSidebarColor,
		DarkSidebarTextColor: in.DarkSidebarTextColor, DarkInputColor: in.DarkInputColor,
		DarkButtonTextColor: in.DarkButtonTextColor, DarkRingColor: in.DarkRingColor,
		DarkLoginCardColor: in.DarkLoginCardColor, BorderRadius: in.BorderRadius,
		FontFamily: in.FontFamily, LoginCardRadius: in.LoginCardRadius,
		LoginCardShadow: in.LoginCardShadow, ButtonStyle: in.ButtonStyle,
		LogoAlign: in.LogoAlign, LoginLayout: in.LoginLayout,
		LogoSize: in.LogoSize, SidebarLogoMode: in.SidebarLogoMode,
		FooterText: in.FooterText, PrivacyURL: in.PrivacyURL,
		TermsURL: in.TermsURL, SupportURL: in.SupportURL, LegalNotice: in.LegalNotice,
	}
}

func (s *Server) resolveBrandingTargetMCP(sess mcpSession, scopeRaw string, id int64) (brandingEditorTarget, string) {
	scope, ok := parseBrandingEditorScope(scopeRaw)
	if !ok || id <= 0 {
		return brandingEditorTarget{}, "invalid branding scope or id"
	}
	if !s.canManageBrandingScope(sess.auth.UserID, scope, id) {
		return brandingEditorTarget{}, "forbidden"
	}
	target, found, err := s.resolveBrandingEditorTarget(scope, id)
	if err != nil {
		return brandingEditorTarget{}, err.Error()
	}
	if !found {
		return brandingEditorTarget{}, "branding target not found"
	}
	return target, ""
}

func (s *Server) showBrandingThemeMCP(sess mcpSession, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
	target, errMsg := s.resolveBrandingTargetMCP(sess, in.ScopeType, in.ScopeID)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(state)
}

func (s *Server) setBrandingDraftMCP(sess mcpSession, in mcpSetBrandingDraftIn) (*mcp.CallToolResult, error) {
	target, errMsg := s.resolveBrandingTargetMCP(sess, in.ScopeType, in.ScopeID)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	b := brandingFromDraftMCP(in)
	if err := b.Validate(); err != nil {
		return errResult(err.Error()), nil
	}
	if _, err := s.saveBrandingEditorDraft(target, b); err != nil {
		return errResult(err.Error()), nil
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(state)
}

func (s *Server) publishBrandingMCP(sess mcpSession, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
	target, errMsg := s.resolveBrandingTargetMCP(sess, in.ScopeType, in.ScopeID)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	if _, err := s.publishBrandingEditor(target); err != nil {
		return errResult(err.Error()), nil
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(state)
}

func (s *Server) discardBrandingDraftMCP(sess mcpSession, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
	target, errMsg := s.resolveBrandingTargetMCP(sess, in.ScopeType, in.ScopeID)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	if _, err := s.discardBrandingEditorDraft(target); err != nil {
		return errResult(err.Error()), nil
	}
	return textResult("branding draft discarded"), nil
}

func (s *Server) rollbackBrandingMCP(sess mcpSession, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
	target, errMsg := s.resolveBrandingTargetMCP(sess, in.ScopeType, in.ScopeID)
	if errMsg != "" {
		return errResult(errMsg), nil
	}
	rolled, err := s.rollbackBrandingEditor(target)
	if err != nil {
		return errResult(err.Error()), nil
	}
	if !rolled {
		return errResult("no previous branding snapshot"), nil
	}
	state, err := s.loadBrandingEditorState(target)
	if err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(state)
}

func (s *Server) registerBrandingThemeMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierOrgOrDomainRead, false, "show_branding_theme", "Show published, draft, rollback snapshot, and WCAG contrast report for a white-label theme",
		func(_ context.Context, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
			return s.showBrandingThemeMCP(sess, in)
		})
	addMCPTool(srv, sess, tierOrgOrDomainWrite, true, "set_branding_draft", "Save a white-label CSS theme draft without publishing live",
		func(_ context.Context, in mcpSetBrandingDraftIn) (*mcp.CallToolResult, error) {
			return s.setBrandingDraftMCP(sess, in)
		})
	addMCPTool(srv, sess, tierOrgOrDomainWrite, true, "publish_branding", "Publish a pending white-label theme draft and retain the previous snapshot for rollback",
		func(_ context.Context, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
			return s.publishBrandingMCP(sess, in)
		})
	addMCPTool(srv, sess, tierOrgOrDomainWrite, true, "discard_branding_draft", "Discard a pending white-label theme draft",
		func(_ context.Context, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
			return s.discardBrandingDraftMCP(sess, in)
		})
	addMCPTool(srv, sess, tierOrgOrDomainWrite, true, "rollback_branding", "Swap the published white-label theme with the previous snapshot",
		func(_ context.Context, in mcpBrandingThemeTargetIn) (*mcp.CallToolResult, error) {
			return s.rollbackBrandingMCP(sess, in)
		})
}

func (s *Server) registerOrgBrandingMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_org_branding", "Show organization white-label branding",
		func(_ context.Context, in mcpOrgIDOnlyIn) (*mcp.CallToolResult, error) {
			b, found, err := s.dir.GetOrgBranding(in.OrgID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"branding": b, "configured": found})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_org_branding", "Update organization white-label branding",
		func(_ context.Context, in mcpOrgBrandingIn) (*mcp.CallToolResult, error) {
			b := brandingFromOrgMCP(in)
			ok, err := s.dir.SetOrgBranding(in.OrgID, b)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("organization not found"), nil
			}
			return textResult("organization branding updated"), nil
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "upload_branding_asset", "Upload white-label logo, favicon, or login background image",
		func(_ context.Context, in mcpBrandingAssetUploadIn) (*mcp.CallToolResult, error) {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in.DataBase64))
			if err != nil {
				return errResult("invalid base64 image payload"), nil
			}
			asset, uErr := s.dir.UpsertBrandingAsset(in.ScopeType, in.ScopeID, in.Kind, raw)
			if uErr != nil {
				return errResult(uErr.Error()), nil
			}
			return jsonResult(asset)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_branding_assets", "List uploaded branding assets for an org or domain",
		func(_ context.Context, in mcpListBrandingAssetsIn) (*mcp.CallToolResult, error) {
			assets, err := s.dir.ListBrandingAssets(in.ScopeType, in.ScopeID)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(assets)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_branding_asset", "Delete an uploaded branding asset",
		func(_ context.Context, in mcpBrandingAssetKeyIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.DeleteBrandingAsset(in.ScopeType, in.ScopeID, in.Kind)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("asset not found"), nil
			}
			return textResult("branding asset deleted"), nil
		})
}

func (s *Server) registerSystemEmailTemplateMCPTools(srv *mcp.Server, sess mcpSession) {
	addMCPTool(srv, sess, tierSystemRead, false, "show_system_email_settings", "Show welcome and quota warning settings",
		func(_ context.Context, _ mcpEmptyIn) (*mcp.CallToolResult, error) {
			set, found, err := s.dir.GetSystemEmailSettings()
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"settings": set, "configured": found})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_system_email_settings", "Update welcome and multi-threshold quota warning settings",
		func(_ context.Context, in mcpSystemEmailSettingsIn) (*mcp.CallToolResult, error) {
			return s.setSystemEmailSettingsMCP(in)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "list_system_email_templates", "List system email template overrides",
		func(_ context.Context, in mcpListSystemTemplatesIn) (*mcp.CallToolResult, error) {
			rows, err := s.dir.ListSystemEmailTemplates(in.ScopeType, in.ScopeID, in.Kind, in.Lang)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(rows)
		})
	addMCPTool(srv, sess, tierSystemRead, false, "show_system_email_template", "Show a system email template override or default",
		func(_ context.Context, in mcpSystemTemplateKeyIn) (*mcp.CallToolResult, error) {
			lang, ok := directory.NormalizeSystemTemplateLang(in.Lang)
			if !ok {
				return errResult("unsupported lang"), nil
			}
			tpl, found, err := s.dir.GetSystemEmailTemplate(in.ScopeType, in.ScopeID, in.Kind, lang)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(map[string]any{"template": tpl, "configured": found})
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "set_system_email_template", "Validate and save a system email HTML/text template",
		func(_ context.Context, in mcpSetSystemTemplateIn) (*mcp.CallToolResult, error) {
			if err := systpl.ValidateTemplateForLang(in.Kind, in.Lang, in.SubjectTemplate, in.HTMLTemplate, in.TextTemplate); err != nil {
				return errResult(err.Error()), nil
			}
			saved, err := s.dir.UpsertSystemEmailTemplate(directory.SystemEmailTemplate{
				ScopeType: in.ScopeType, ScopeID: in.ScopeID, Kind: in.Kind, Lang: in.Lang, Enabled: in.Enabled,
				SubjectTemplate: in.SubjectTemplate, HTMLTemplate: in.HTMLTemplate, TextTemplate: in.TextTemplate,
				UpdatedBy: sess.auth.Username,
			})
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(saved)
		})
	addMCPTool(srv, sess, tierSystemWrite, true, "delete_system_email_template", "Delete a system email template override",
		func(_ context.Context, in mcpSystemTemplateKeyIn) (*mcp.CallToolResult, error) {
			ok, err := s.dir.DeleteSystemEmailTemplate(in.ScopeType, in.ScopeID, in.Kind, in.Lang)
			if err != nil {
				return errResult(err.Error()), nil
			}
			if !ok {
				return errResult("template not found"), nil
			}
			return textResult("system email template deleted"), nil
		})
	addMCPTool(srv, sess, tierSystemRead, false, "preview_system_email_template", "Render a preview for a system email template",
		func(_ context.Context, in mcpPreviewSystemTemplateIn) (*mcp.CallToolResult, error) {
			out, err := systpl.Preview(s.dir, in.Domain, in.Kind, in.Lang, in.SubjectTemplate, in.HTMLTemplate, in.TextTemplate)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (s *Server) setSystemEmailSettingsMCP(in mcpSystemEmailSettingsIn) (*mcp.CallToolResult, error) {
	norm, err := directory.NormalizeQuotaWarnThresholds(in.QuotaWarnThresholds, in.QuotaWarnThresholdPct)
	if err != nil {
		return errResult(err.Error()), nil
	}
	admThr := in.QuotaWarnAdminThresholdPct
	if admThr == 0 {
		admThr = 95
	}
	set := directory.SystemEmailSettings{
		WelcomeAutoSend:            in.WelcomeAutoSend,
		QuotaWarnEnabled:           in.QuotaWarnEnabled,
		QuotaWarnThresholdPct:      norm[0],
		QuotaWarnThresholds:        norm,
		QuotaWarnCooldownHours:     in.QuotaWarnCooldownHours,
		QuotaWarnIntervalMinutes:   in.QuotaWarnIntervalMinutes,
		QuotaWarnNotifyAdmin:       in.QuotaWarnNotifyAdmin,
		QuotaWarnAdminThresholdPct: admThr,
		QuotaWarnAdminEmail:        in.QuotaWarnAdminEmail,
	}
	if err := s.dir.SetSystemEmailSettings(set); err != nil {
		return errResult(err.Error()), nil
	}
	return jsonResult(set)
}
