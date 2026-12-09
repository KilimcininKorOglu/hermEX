package admin

import (
	"encoding/json"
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
		cfg = directory.IRMSettings{Enabled: false}
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetIRMSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cfg := directory.IRMSettings{Enabled: req.Enabled}
	if err := s.dir.SetIRMSettings(cfg); err != nil {
		s.fail(w, "could not save IRM settings", err, http.StatusInternalServerError)
		return
	}
	s.auditIRMAction(r, "irm_settings.update", "irm", "global", map[string]any{"enabled": req.Enabled})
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
		cfg = directory.IRMSettings{Enabled: false}
	}
	tpls, terr := s.dir.ListIRMTemplates()
	if !s.noteRead(failed, "irm", "what.irmSettings", terr) {
		return
	}
	data["IRMEnabled"] = cfg.Enabled
	data["IRMTemplates"] = tpls
}

func (s *Server) handleUISaveIRMSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	enabled := r.PostFormValue("irm_enabled") == "1" || r.PostFormValue("irm_enabled") == "on"
	if err := s.dir.SetIRMSettings(directory.IRMSettings{Enabled: enabled}); err != nil {
		s.render(w, r, "irm-panel", s.settingsPageData(r, s.failNotice("irm.saveFailed", err)))
		return
	}
	s.auditIRMAction(r, "irm_settings.update", "irm", "global", map[string]any{"enabled": enabled})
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
		Enabled:                   r.PostFormValue("enabled") != "0",
	}
}

func formCheck(r *http.Request, name string) bool {
	v := r.PostFormValue(name)
	return v == "1" || v == "on" || v == "true"
}
