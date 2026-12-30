package admin

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/systpl"
)

const maxBrandingUploadBytes = directory.MaxLoginBgAssetBytes + 64*1024

func (s *Server) addOrgBranding(data map[string]any, failed readFailures, orgID int64) {
	b, _, err := s.dir.GetOrgBranding(orgID)
	if s.noteRead(failed, "orgBranding", "what.branding", err) {
		data["OrgBranding"] = b
	}
	if assets, aErr := s.dir.ListBrandingAssets(directory.BrandingScopeOrg, orgID); aErr == nil {
		data["OrgBrandingAssets"] = assets
	}
}

func (s *Server) addDomainBrandingAssets(data map[string]any, domID int64) {
	if assets, err := s.dir.ListBrandingAssets(directory.BrandingScopeDomain, domID); err == nil {
		data["DomainBrandingAssets"] = assets
	}
}

func brandingFieldPointers(b *directory.DomainBranding) map[string]*string {
	return map[string]*string{
		"app_name":                &b.AppName,
		"logo_url":                &b.LogoURL,
		"favicon_url":             &b.FaviconURL,
		"login_bg_url":            &b.LoginBgURL,
		"login_bg_color":          &b.LoginBgColor,
		"primary_color":           &b.PrimaryColor,
		"accent_color":            &b.AccentColor,
		"background_color":        &b.BackgroundColor,
		"surface_color":           &b.SurfaceColor,
		"text_color":              &b.TextColor,
		"sidebar_color":           &b.SidebarColor,
		"border_color":            &b.BorderColor,
		"muted_color":             &b.MutedColor,
		"sidebar_text_color":      &b.SidebarTextColor,
		"input_color":             &b.InputColor,
		"button_text_color":       &b.ButtonTextColor,
		"ring_color":              &b.RingColor,
		"login_card_color":        &b.LoginCardColor,
		"dark_primary_color":      &b.DarkPrimaryColor,
		"dark_background_color":   &b.DarkBackgroundColor,
		"dark_surface_color":      &b.DarkSurfaceColor,
		"dark_text_color":         &b.DarkTextColor,
		"dark_border_color":       &b.DarkBorderColor,
		"dark_muted_color":        &b.DarkMutedColor,
		"dark_sidebar_color":      &b.DarkSidebarColor,
		"dark_sidebar_text_color": &b.DarkSidebarTextColor,
		"dark_input_color":        &b.DarkInputColor,
		"dark_button_text_color":  &b.DarkButtonTextColor,
		"dark_ring_color":         &b.DarkRingColor,
		"dark_login_card_color":   &b.DarkLoginCardColor,
		"border_radius":           &b.BorderRadius,
		"font_family":             &b.FontFamily,
		"login_card_radius":       &b.LoginCardRadius,
		"login_card_shadow":       &b.LoginCardShadow,
		"button_style":            &b.ButtonStyle,
		"logo_align":              &b.LogoAlign,
		"login_layout":            &b.LoginLayout,
		"logo_size":               &b.LogoSize,
		"sidebar_logo_mode":       &b.SidebarLogoMode,
		"footer_text":             &b.FooterText,
		"privacy_url":             &b.PrivacyURL,
		"terms_url":               &b.TermsURL,
		"support_url":             &b.SupportURL,
		"legal_notice":            &b.LegalNotice,
	}
}

func applyBrandingFormValues(r *http.Request, b *directory.DomainBranding) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	fields := brandingFieldPointers(b)
	for key, dst := range fields {
		if _, present := r.PostForm[key]; present {
			*dst = strings.TrimSpace(r.PostFormValue(key))
		}
	}
	return nil
}

func brandingFromForm(r *http.Request) (directory.DomainBranding, error) {
	var b directory.DomainBranding
	if err := applyBrandingFormValues(r, &b); err != nil {
		return directory.DomainBranding{}, err
	}
	return b, nil
}

func (s *Server) handleGetOrgBranding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	b, found, err := s.dir.GetOrgBranding(orgID)
	if err != nil {
		s.fail(w, "could not read organization branding", err, http.StatusInternalServerError)
		return
	}
	assets, aErr := s.dir.ListBrandingAssets(directory.BrandingScopeOrg, orgID)
	if aErr != nil {
		s.fail(w, "could not list organization branding assets", aErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"branding": b, "configured": found, "assets": assets})
}

func (s *Server) handleSetOrgBranding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	var b directory.DomainBranding
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&b); err != nil {
		http.Error(w, "invalid branding payload", http.StatusBadRequest)
		return
	}
	found, err := s.dir.SetOrgBranding(orgID, b)
	if err != nil {
		s.fail(w, "invalid branding", err, http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "no such organization", http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleUISaveOrgBranding(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	orgID, ok := orgIDParam(w, r)
	if !ok {
		return
	}
	data := map[string]any{}
	b, _, gErr := s.dir.GetOrgBranding(orgID)
	if gErr != nil {
		data["Error"] = s.notice("domainDetail.brandingFailed", gErr)
		s.render(w, r, "user-status", data)
		return
	}
	if fErr := applyBrandingFormValues(r, &b); fErr != nil {
		data["Error"] = "domainDetail.brandingInvalid"
	} else if err := b.Validate(); err != nil {
		data["Error"] = "domainDetail.brandingInvalid"
	} else if found, sErr := s.dir.SetOrgBranding(orgID, b); sErr != nil {
		data["Error"] = s.notice("domainDetail.brandingFailed", sErr)
	} else if !found {
		data["Error"] = "orgDetail.noSuchOrg"
	} else {
		data["Saved"] = true
	}
	s.render(w, r, "user-status", data)
}

func (s *Server) handleUploadBrandingAsset(w http.ResponseWriter, r *http.Request) {
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidBrandingAssetScope(scope, id) || !directory.IsValidBrandingAssetKind(kind) {
		http.Error(w, "invalid asset target", http.StatusBadRequest)
		return
	}
	if !s.canManageBrandingScope(claimsOf(r).UserID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	data, rErr := readUploadedAssetBytes(w, r)
	if rErr != nil {
		http.Error(w, "invalid image upload", http.StatusBadRequest)
		return
	}
	asset, uErr := s.dir.UpsertBrandingAsset(scope, id, kind, data)
	if uErr != nil {
		s.fail(w, "invalid branding asset", uErr, http.StatusBadRequest)
		return
	}
	writeJSONStatus(w, http.StatusCreated, asset)
}

func (s *Server) handleDeleteBrandingAsset(w http.ResponseWriter, r *http.Request) {
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidBrandingAssetScope(scope, id) || !directory.IsValidBrandingAssetKind(kind) {
		http.Error(w, "invalid asset target", http.StatusBadRequest)
		return
	}
	if !s.canManageBrandingScope(claimsOf(r).UserID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, dErr := s.dir.DeleteBrandingAsset(scope, id, kind)
	if dErr != nil {
		s.fail(w, "could not delete asset", dErr, http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "asset not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUIUploadBrandingAsset(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PostFormValue("kind")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidBrandingAssetScope(scope, id) || !directory.IsValidBrandingAssetKind(kind) {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.assetInvalid"})
		return
	}
	if !s.canManageBrandingScope(cl.UserID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	raw, rErr := readUploadedAssetBytes(w, r)
	if rErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.assetInvalid"})
		return
	}
	if _, uErr := s.dir.UpsertBrandingAsset(scope, id, kind, raw); uErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.assetInvalid", uErr)})
		return
	}
	s.render(w, r, "user-status", map[string]any{"Saved": true})
}

func readUploadedAssetBytes(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBrandingUploadBytes)
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		if err := r.ParseMultipartForm(maxBrandingUploadBytes); err != nil {
			return nil, err
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			return nil, err
		}
		defer func() {
			if cerr := file.Close(); cerr != nil {
				log.Printf("admin: close upload file: %v", cerr)
			}
		}()
		return io.ReadAll(io.LimitReader(file, maxBrandingUploadBytes))
	}
	return io.ReadAll(io.LimitReader(r.Body, maxBrandingUploadBytes))
}

func (s *Server) canManageBrandingScope(userID int64, scope string, scopeID int64) bool {
	if scope == directory.BrandingScopeOrg {
		return s.hasOrgScope(userID, scopeID)
	}
	if scope == directory.BrandingScopeDomain {
		return domainWriteAllowed(s.adminPerms(userID), scopeID)
	}
	return false
}

// --- System Email Templates API & UI ---

type systemTemplateInput struct {
	ScopeType       string `json:"scope_type"`
	ScopeID         int64  `json:"scope_id"`
	Kind            string `json:"kind"`
	Lang            string `json:"lang"`
	Enabled         bool   `json:"enabled"`
	SubjectTemplate string `json:"subject_template"`
	HTMLTemplate    string `json:"html_template"`
	TextTemplate    string `json:"text_template"`
}

func (s *Server) handleGetSystemEmailSettings(w http.ResponseWriter, r *http.Request) {
	set, found, err := s.dir.GetSystemEmailSettings()
	if err != nil {
		s.fail(w, "could not read system email settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"settings": set, "configured": found})
}

func (s *Server) handleSetSystemEmailSettings(w http.ResponseWriter, r *http.Request) {
	var set directory.SystemEmailSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&set); err != nil {
		http.Error(w, "invalid settings payload", http.StatusBadRequest)
		return
	}
	norm, err := directory.NormalizeQuotaWarnThresholds(set.QuotaWarnThresholds, set.QuotaWarnThresholdPct)
	if err != nil {
		s.fail(w, "invalid settings", err, http.StatusBadRequest)
		return
	}
	set.QuotaWarnThresholds = norm
	set.QuotaWarnThresholdPct = norm[0]
	if set.QuotaWarnAdminThresholdPct == 0 {
		set.QuotaWarnAdminThresholdPct = 95
	}
	if err := s.dir.SetSystemEmailSettings(set); err != nil {
		s.fail(w, "invalid settings", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, set)
}

func (s *Server) handleListSystemEmailTemplates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := strings.ToLower(strings.TrimSpace(q.Get("scope_type")))
	kind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	lang := strings.ToLower(strings.TrimSpace(q.Get("lang")))
	if lang != "" && !directory.IsValidSystemTemplateLang(lang) {
		http.Error(w, "invalid lang", http.StatusBadRequest)
		return
	}
	var scopeID int64
	if raw := strings.TrimSpace(q.Get("scope_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			http.Error(w, "invalid scope_id", http.StatusBadRequest)
			return
		}
		scopeID = parsed
	}
	rows, err := s.dir.ListSystemEmailTemplates(scope, scopeID, kind, lang)
	if err != nil {
		s.fail(w, "could not list templates", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (s *Server) handleUpsertSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	var in systemTemplateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 160*1024)).Decode(&in); err != nil {
		http.Error(w, "invalid template payload", http.StatusBadRequest)
		return
	}
	if err := systpl.ValidateTemplateForLang(in.Kind, in.Lang, in.SubjectTemplate, in.HTMLTemplate, in.TextTemplate); err != nil {
		s.fail(w, "unsafe or invalid template", err, http.StatusBadRequest)
		return
	}
	saved, err := s.dir.UpsertSystemEmailTemplate(directory.SystemEmailTemplate{
		ScopeType:       in.ScopeType,
		ScopeID:         in.ScopeID,
		Kind:            in.Kind,
		Lang:            in.Lang,
		Enabled:         in.Enabled,
		SubjectTemplate: in.SubjectTemplate,
		HTMLTemplate:    in.HTMLTemplate,
		TextTemplate:    in.TextTemplate,
		UpdatedBy:       claimsOf(r).Login,
	})
	if err != nil {
		s.fail(w, "could not save template", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, saved)
}

func (s *Server) handleDeleteSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	lang, langOK := directory.NormalizeSystemTemplateLang(r.URL.Query().Get("lang"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !langOK || !directory.IsValidSystemTemplateScope(scope, id) || !directory.IsValidSystemTemplateKind(kind) {
		http.Error(w, "invalid template target", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteSystemEmailTemplate(scope, id, kind, lang)
	if err != nil {
		s.fail(w, "could not delete template", err, http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "template not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePreviewSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain          string `json:"domain"`
		Kind            string `json:"kind"`
		Lang            string `json:"lang"`
		SubjectTemplate string `json:"subject_template"`
		HTMLTemplate    string `json:"html_template"`
		TextTemplate    string `json:"text_template"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 160*1024)).Decode(&in); err != nil {
		http.Error(w, "invalid preview payload", http.StatusBadRequest)
		return
	}
	out, err := systpl.Preview(s.dir, in.Domain, in.Kind, in.Lang, in.SubjectTemplate, in.HTMLTemplate, in.TextTemplate)
	if err != nil {
		s.fail(w, "template preview failed", err, http.StatusBadRequest)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleUIEmailTemplates(w http.ResponseWriter, r *http.Request) {
	if !s.uiRequireSystemPage(w, r) {
		return
	}
	failed := readFailures{}
	data := map[string]any{
		"Nav":        "emailTemplates",
		"CSRF":       csrfCookieValue(r),
		"ReadFailed": failed,
		"Kinds": []string{
			directory.SystemTemplateOOF,
			directory.SystemTemplateQuarantine,
			directory.SystemTemplateWelcome,
			directory.SystemTemplateQuotaWarn,
			directory.SystemTemplateSecurityAlert,
		},
	}
	settings, _, err := s.dir.GetSystemEmailSettings()
	if s.noteRead(failed, "systemEmailSettings", "what.systemEmailSettings", err) {
		data["Settings"] = settings
		data["ThresholdsCSV"] = directory.FormatQuotaWarnThresholds(settings.QuotaWarnThresholds)
	}
	s.populateQuotaWarningViewData(data)
	if templates, tErr := s.dir.ListSystemEmailTemplates("", 0, "", ""); tErr == nil {
		data["Templates"] = templates
	} else {
		data["TemplatesError"] = s.notice("whitelabel.loadFailed", tErr)
	}
	s.populateEditTemplate(data, r)
	if doms, dErr := s.dir.ListDomains(); dErr == nil {
		data["Domains"] = doms
	}
	if orgs, oErr := s.dir.ListOrgs(); oErr == nil {
		data["Orgs"] = orgs
	}
	s.render(w, r, "email_templates.html", data)
}

func (s *Server) populateEditTemplate(data map[string]any, r *http.Request) {
	q := r.URL.Query()
	scope := strings.ToLower(strings.TrimSpace(q.Get("scope_type")))
	kind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	lang, langOK := directory.NormalizeSystemTemplateLang(q.Get("lang"))
	id, err := parseTemplateScopeID(q.Get("scope_id"))
	if scope == "" || kind == "" || err != nil || !langOK {
		return
	}
	if !directory.IsValidSystemTemplateScope(scope, id) || !directory.IsValidSystemTemplateKind(kind) {
		return
	}
	if tpl, found, gErr := s.dir.GetSystemEmailTemplate(scope, id, kind, lang); gErr == nil && found {
		data["EditTemplate"] = tpl
		return
	}
	data["EditTemplate"] = directory.SystemEmailTemplate{
		ScopeType: scope, ScopeID: id, Kind: kind, Lang: lang, Enabled: true,
	}
}

func (s *Server) handleUIPreviewSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	domain := strings.TrimSpace(r.PostFormValue("domain"))
	kind := strings.ToLower(strings.TrimSpace(r.PostFormValue("kind")))
	lang := strings.ToLower(strings.TrimSpace(r.PostFormValue("lang")))
	subjectTpl := strings.TrimSpace(r.PostFormValue("subject_template"))
	htmlTpl := r.PostFormValue("html_template")
	textTpl := r.PostFormValue("text_template")
	out, err := systpl.Preview(s.dir, domain, kind, lang, subjectTpl, htmlTpl, textTpl)
	if err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.templateInvalid", err)})
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleUISaveSystemEmailSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	set, errMsg := parseSystemEmailSettingsForm(r)
	if errMsg != "" {
		s.render(w, r, "user-status", map[string]any{"Error": errMsg})
		return
	}
	if err := s.dir.SetSystemEmailSettings(set); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.settingsInvalid", err)})
		return
	}
	s.render(w, r, "user-status", map[string]any{"Saved": true})
}

func parseSystemEmailSettingsForm(r *http.Request) (directory.SystemEmailSettings, string) {
	cool, cErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("quota_warn_cooldown_hours")))
	ivl, iErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("quota_warn_interval_minutes")))
	if cErr != nil || iErr != nil {
		return directory.SystemEmailSettings{}, "whitelabel.settingsInvalid"
	}
	thresholds, errMsg := parseFormThresholds(r)
	if errMsg != "" {
		return directory.SystemEmailSettings{}, errMsg
	}
	adminThr := 95
	if raw := strings.TrimSpace(r.PostFormValue("quota_warn_admin_threshold_pct")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return directory.SystemEmailSettings{}, "whitelabel.settingsInvalid"
		}
		adminThr = n
	}
	return directory.SystemEmailSettings{
		WelcomeAutoSend:            r.PostFormValue("welcome_auto_send") != "",
		QuotaWarnEnabled:           r.PostFormValue("quota_warn_enabled") != "",
		QuotaWarnThresholdPct:      thresholds[0],
		QuotaWarnThresholds:        thresholds,
		QuotaWarnCooldownHours:     cool,
		QuotaWarnIntervalMinutes:   ivl,
		QuotaWarnNotifyAdmin:       r.PostFormValue("quota_warn_notify_admin") != "",
		QuotaWarnAdminThresholdPct: adminThr,
		QuotaWarnAdminEmail:        strings.TrimSpace(r.PostFormValue("quota_warn_admin_email")),
	}, ""
}

func parseFormThresholds(r *http.Request) ([]int, string) {
	if csv := strings.TrimSpace(r.PostFormValue("quota_warn_thresholds")); csv != "" {
		parsed, err := directory.ParseQuotaWarnThresholds(csv)
		if err != nil || len(parsed) == 0 {
			return nil, "whitelabel.settingsInvalid"
		}
		return parsed, ""
	}
	rawSingle := strings.TrimSpace(r.PostFormValue("quota_warn_threshold_pct"))
	if rawSingle == "" {
		return directory.DefaultQuotaWarnThresholds(), ""
	}
	n, err := strconv.Atoi(rawSingle)
	if err != nil {
		return nil, "whitelabel.settingsInvalid"
	}
	norm, nErr := directory.NormalizeQuotaWarnThresholds(nil, n)
	if nErr != nil {
		return nil, "whitelabel.settingsInvalid"
	}
	return norm, ""
}

func (s *Server) handleUISaveSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, idErr := parseTemplateScopeID(r.PostFormValue("scope_id"))
	if idErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.templateInvalid"})
		return
	}
	kind := strings.ToLower(strings.TrimSpace(r.PostFormValue("kind")))
	lang, langOK := directory.NormalizeSystemTemplateLang(r.PostFormValue("lang"))
	if !langOK {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.templateInvalid"})
		return
	}
	subjectTpl := strings.TrimSpace(r.PostFormValue("subject_template"))
	htmlTpl := r.PostFormValue("html_template")
	textTpl := r.PostFormValue("text_template")
	if err := systpl.ValidateTemplateForLang(kind, lang, subjectTpl, htmlTpl, textTpl); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.templateInvalid", err)})
		return
	}
	_, err := s.dir.UpsertSystemEmailTemplate(directory.SystemEmailTemplate{
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		Kind:            kind,
		Lang:            lang,
		Enabled:         r.PostFormValue("enabled") != "",
		SubjectTemplate: subjectTpl,
		HTMLTemplate:    htmlTpl,
		TextTemplate:    textTpl,
		UpdatedBy:       cl.Login,
	})
	if err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.templateInvalid", err)})
		return
	}
	s.render(w, r, "user-status", map[string]any{"Saved": true})
}

func (s *Server) handleUIDeleteSystemEmailTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	lang, langOK := directory.NormalizeSystemTemplateLang(r.FormValue("lang"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !langOK {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.templateInvalid"})
		return
	}
	if _, dErr := s.dir.DeleteSystemEmailTemplate(scope, id, kind, lang); dErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.templateInvalid", dErr)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/email-templates")
	w.WriteHeader(http.StatusOK)
}

func parseTemplateScopeID(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil
	}
	return strconv.ParseInt(s, 10, 64)
}
