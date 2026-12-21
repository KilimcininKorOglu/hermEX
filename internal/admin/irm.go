package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

func (s *Server) handleGetIRMSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetIRMSettings()
	if err != nil {
		s.fail(w, "could not read IRM settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultIRMSettings()
	}
	writeJSON(w, cfg)
}

type irmSettingsPatch struct {
	Enabled             *bool   `json:"enabled"`
	ExternalPolicy      *string `json:"external_policy"`
	EnforceIMAPPOP3JMAP *bool   `json:"enforce_imap_pop3_jmap"`
	WatermarkEnabled    *bool   `json:"watermark_enabled"`
	WatermarkText       *string `json:"watermark_text"`
	WatermarkOpacity    *int    `json:"watermark_opacity"`
}

func mergeIRMSettingsPatch(base directory.IRMSettings, req irmSettingsPatch) directory.IRMSettings {
	if req.Enabled != nil {
		base.Enabled = *req.Enabled
	}
	if req.ExternalPolicy != nil {
		base.ExternalPolicy = *req.ExternalPolicy
	}
	if req.EnforceIMAPPOP3JMAP != nil {
		base.EnforceIMAPPOP3JMAP = *req.EnforceIMAPPOP3JMAP
	}
	if req.WatermarkEnabled != nil {
		base.WatermarkEnabled = *req.WatermarkEnabled
	}
	if req.WatermarkText != nil {
		base.WatermarkText = *req.WatermarkText
	}
	if req.WatermarkOpacity != nil {
		base.WatermarkOpacity = *req.WatermarkOpacity
	}
	return base
}

func (s *Server) handleSetIRMSettings(w http.ResponseWriter, r *http.Request) {
	var req irmSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetIRMSettings()
	if err != nil {
		s.fail(w, "could not read IRM settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.DefaultIRMSettings()
	}
	cfg := mergeIRMSettingsPatch(cur, req)
	if err := s.dir.SetIRMSettings(cfg); err != nil {
		http.Error(w, "invalid IRM settings", http.StatusBadRequest)
		return
	}
	saved, ok, gerr := s.dir.GetIRMSettings()
	if gerr == nil && ok {
		cfg = saved
	}
	s.auditIRMAction(r, "irm_settings.update", "irm", "global", map[string]any{
		"enabled":                cfg.Enabled,
		"external_policy":        cfg.ExternalPolicy,
		"enforce_imap_pop3_jmap": cfg.EnforceIMAPPOP3JMAP,
		"watermark_enabled":      cfg.WatermarkEnabled,
		"watermark_opacity":      cfg.WatermarkOpacity,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleListIRMTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := s.dir.ListIRMTemplates()
	if err != nil {
		s.fail(w, "could not list IRM templates", err, http.StatusInternalServerError)
		return
	}
	if list == nil {
		list = []directory.IRMTemplate{}
	}
	writeJSON(w, list)
}

func (s *Server) handleGetIRMTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid template id", http.StatusBadRequest)
		return
	}
	tpl, found, err := s.dir.GetIRMTemplate(id)
	if err != nil {
		s.fail(w, "could not read IRM template", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "IRM template not found", http.StatusNotFound)
		return
	}
	writeJSON(w, tpl)
}

func (s *Server) handleCreateIRMTemplate(w http.ResponseWriter, r *http.Request) {
	var tpl directory.IRMTemplate
	if err := json.NewDecoder(r.Body).Decode(&tpl); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateIRMTemplate(tpl)
	if err != nil {
		http.Error(w, "invalid IRM template", http.StatusBadRequest)
		return
	}
	created, found, gerr := s.dir.GetIRMTemplate(id)
	if gerr != nil || !found {
		s.fail(w, "could not reload IRM template", gerr, http.StatusInternalServerError)
		return
	}
	s.auditIRMAction(r, "irm_template.create", "irm_template", strconv.FormatInt(id, 10), map[string]any{"name": created.Name})
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, created)
}

func (s *Server) handleUpdateIRMTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid template id", http.StatusBadRequest)
		return
	}
	var tpl directory.IRMTemplate
	if err := json.NewDecoder(r.Body).Decode(&tpl); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	tpl.ID = id
	ok, err := s.dir.UpdateIRMTemplate(tpl)
	if err != nil {
		http.Error(w, "invalid IRM template", http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "IRM template not found", http.StatusNotFound)
		return
	}
	updated, found, gerr := s.dir.GetIRMTemplate(id)
	if gerr != nil || !found {
		s.fail(w, "could not reload IRM template", gerr, http.StatusInternalServerError)
		return
	}
	s.auditIRMAction(r, "irm_template.update", "irm_template", strconv.FormatInt(id, 10), map[string]any{"name": updated.Name})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteIRMTemplate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid template id", http.StatusBadRequest)
		return
	}
	ok, err := s.dir.DeleteIRMTemplate(id)
	if errors.Is(err, directory.ErrBuiltinIRMTemplate) {
		http.Error(w, "built-in IRM template cannot be deleted", http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, "could not delete IRM template", err, http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "IRM template not found", http.StatusNotFound)
		return
	}
	s.auditIRMAction(r, "irm_template.delete", "irm_template", strconv.FormatInt(id, 10), nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) fillIRMSettings(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetIRMSettings()
	if !s.noteRead(failed, "irm", "what.irmSettings", err) {
		return
	}
	if !found {
		cfg = directory.DefaultIRMSettings()
	}
	tpls, terr := s.dir.ListIRMTemplates()
	if !s.noteRead(failed, "irm", "what.irmSettings", terr) {
		return
	}
	data["IRMEnabled"] = cfg.Enabled
	data["IRMExternalPolicy"] = cfg.ExternalPolicy
	data["IRMEnforceClassic"] = cfg.EnforceIMAPPOP3JMAP
	data["IRMWatermarkEnabled"] = cfg.WatermarkEnabled
	data["IRMWatermarkText"] = cfg.WatermarkText
	data["IRMWatermarkOpacity"] = cfg.WatermarkOpacity
	data["IRMTemplates"] = tpls
}

func (s *Server) handleUISaveIRMSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg := directory.IRMSettings{
		Enabled:             formCheck(r, "irm_enabled"),
		ExternalPolicy:      strings.TrimSpace(r.PostFormValue("external_policy")),
		EnforceIMAPPOP3JMAP: formCheck(r, "enforce_imap_pop3_jmap"),
		WatermarkEnabled:    formCheck(r, "watermark_enabled"),
		WatermarkText:       strings.TrimSpace(r.PostFormValue("watermark_text")),
		WatermarkOpacity:    formInt(r, "watermark_opacity"),
	}
	if err := s.dir.SetIRMSettings(cfg); err != nil {
		s.render(w, r, "irm-panel", s.settingsPageData(r, s.failNotice("irm.saveFailed", err)))
		return
	}
	s.auditIRMAction(r, "irm_settings.update", "irm", "global", map[string]any{
		"enabled":                cfg.Enabled,
		"external_policy":        cfg.ExternalPolicy,
		"enforce_imap_pop3_jmap": cfg.EnforceIMAPPOP3JMAP,
		"watermark_enabled":      cfg.WatermarkEnabled,
		"watermark_opacity":      cfg.WatermarkOpacity,
	})
	s.render(w, r, "irm-panel", s.settingsPageData(r, okNotice("irm.saved")))
}

func (s *Server) handleUICreateIRMTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	tpl := parseIRMTemplateForm(r)
	id, err := s.dir.CreateIRMTemplate(tpl)
	if err != nil {
		s.render(w, r, "irm-panel", s.settingsPageData(r, s.failNotice("irm.templateSaveFailed", err)))
		return
	}
	s.auditIRMAction(r, "irm_template.create", "irm_template", strconv.FormatInt(id, 10), map[string]any{"name": tpl.Name})
	s.render(w, r, "irm-panel", s.settingsPageData(r, okNotice("irm.templateSaved")))
}

func (s *Server) handleUIUpdateIRMTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "irm-panel", s.settingsPageData(r, errorNotice("irm.templateInvalid")))
		return
	}
	tpl := parseIRMTemplateForm(r)
	tpl.ID = id
	ok, err := s.dir.UpdateIRMTemplate(tpl)
	if err != nil || !ok {
		s.render(w, r, "irm-panel", s.settingsPageData(r, s.failNotice("irm.templateSaveFailed", err)))
		return
	}
	s.auditIRMAction(r, "irm_template.update", "irm_template", strconv.FormatInt(id, 10), map[string]any{"name": tpl.Name})
	s.render(w, r, "irm-panel", s.settingsPageData(r, okNotice("irm.templateSaved")))
}

func (s *Server) handleUIDeleteIRMTemplate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.render(w, r, "irm-panel", s.settingsPageData(r, errorNotice("irm.templateInvalid")))
		return
	}
	ok, err := s.dir.DeleteIRMTemplate(id)
	if errors.Is(err, directory.ErrBuiltinIRMTemplate) {
		s.render(w, r, "irm-panel", s.settingsPageData(r, errorNotice("irm.builtinProtected")))
		return
	}
	if err != nil || !ok {
		s.render(w, r, "irm-panel", s.settingsPageData(r, s.failNotice("irm.templateDeleteFailed", err)))
		return
	}
	s.auditIRMAction(r, "irm_template.delete", "irm_template", strconv.FormatInt(id, 10), nil)
	s.render(w, r, "irm-panel", s.settingsPageData(r, okNotice("irm.templateDeleted")))
}

func (s *Server) auditIRMAction(r *http.Request, action, targetType, target string, details map[string]any) {
	s.recordAudit(r, directory.AuditEvent{
		Category:    "system",
		Action:      action,
		TargetType:  targetType,
		Target:      target,
		DetailsJSON: encodeSanitizedDetails(details),
	})
}

func parseIRMTemplateForm(r *http.Request) directory.IRMTemplate {
	expiry := max(formInt(r, "content_expiry_days"), 0)
	return directory.IRMTemplate{
		TemplateUUID:              strings.TrimSpace(r.PostFormValue("template_uuid")),
		Name:                      strings.TrimSpace(r.PostFormValue("name")),
		Description:               strings.TrimSpace(r.PostFormValue("description")),
		EditAllowed:               formCheck(r, "edit_allowed"),
		ReplyAllowed:              formCheck(r, "reply_allowed"),
		ReplyAllAllowed:           formCheck(r, "reply_all_allowed"),
		ForwardAllowed:            formCheck(r, "forward_allowed"),
		ModifyRecipientsAllowed:   formCheck(r, "modify_recipients_allowed"),
		ExtractAllowed:            formCheck(r, "extract_allowed"),
		PrintAllowed:              formCheck(r, "print_allowed"),
		ExportAllowed:             formCheck(r, "export_allowed"),
		ProgrammaticAccessAllowed: formCheck(r, "programmatic_access_allowed"),
		ContentExpiryDays:         expiry,
		WatermarkEnabled:          r.PostFormValue("watermark_enabled") != "0",
		WatermarkText:             strings.TrimSpace(r.PostFormValue("watermark_text")),
		Enabled:                   r.PostFormValue("enabled") != "0",
	}
}

func formCheck(r *http.Request, name string) bool {
	v := r.PostFormValue(name)
	return v == "1" || v == "on" || v == "true"
}
