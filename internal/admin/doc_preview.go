package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/docpreview"
	"hermex/internal/logging"
)

type documentPreviewPatch struct {
	Enabled                  *bool   `json:"enabled"`
	MaxFileBytes             *int    `json:"max_file_bytes"`
	AllowPDF                 *bool   `json:"allow_pdf"`
	AllowOffice              *bool   `json:"allow_office"`
	AllowEML                 *bool   `json:"allow_eml"`
	AllowCalendarContact     *bool   `json:"allow_calendar_contact"`
	AllowCode                *bool   `json:"allow_code"`
	AllowImages              *bool   `json:"allow_images"`
	MaxCodeLines             *int    `json:"max_code_lines"`
	OnlyOfficeEnabled        *bool   `json:"onlyoffice_enabled"`
	OnlyOfficeURL            *string `json:"onlyoffice_url"`
	OnlyOfficeJWTSecret      *string `json:"onlyoffice_jwt_secret"`
	ClearOnlyOfficeJWTSecret *bool   `json:"clear_onlyoffice_jwt_secret"`
	OnlyOfficePublicBaseURL  *string `json:"onlyoffice_public_base_url"`
	OnlyOfficeAllowInternal  *bool   `json:"onlyoffice_allow_internal"`
}

func (s *Server) effectiveDocumentPreviewSettings() (directory.DocumentPreviewSettings, error) {
	st, found, err := s.dir.GetDocumentPreviewSettings()
	if err != nil {
		return directory.DocumentPreviewSettings{}, err
	}
	if !found {
		return directory.DefaultDocumentPreviewSettings(), nil
	}
	return st, nil
}

func mergeDocumentPreviewPatch(cur directory.DocumentPreviewSettings, p documentPreviewPatch) directory.DocumentPreviewSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.MaxFileBytes = orKeep(p.MaxFileBytes, cur.MaxFileBytes)
	next.AllowPDF = orKeep(p.AllowPDF, cur.AllowPDF)
	next.AllowOffice = orKeep(p.AllowOffice, cur.AllowOffice)
	next.AllowEML = orKeep(p.AllowEML, cur.AllowEML)
	next.AllowCalendarContact = orKeep(p.AllowCalendarContact, cur.AllowCalendarContact)
	next.AllowCode = orKeep(p.AllowCode, cur.AllowCode)
	next.AllowImages = orKeep(p.AllowImages, cur.AllowImages)
	next.MaxCodeLines = orKeep(p.MaxCodeLines, cur.MaxCodeLines)
	next.OnlyOfficeEnabled = orKeep(p.OnlyOfficeEnabled, cur.OnlyOfficeEnabled)
	next.OnlyOfficeURL = orKeep(p.OnlyOfficeURL, cur.OnlyOfficeURL)
	next.OnlyOfficePublicBaseURL = orKeep(p.OnlyOfficePublicBaseURL, cur.OnlyOfficePublicBaseURL)
	next.OnlyOfficeAllowInternal = orKeep(p.OnlyOfficeAllowInternal, cur.OnlyOfficeAllowInternal)
	next.OnlyOfficeJWTSecretInput = ""
	next.ClearOnlyOfficeJWTSecret = false
	if p.ClearOnlyOfficeJWTSecret != nil && *p.ClearOnlyOfficeJWTSecret {
		next.ClearOnlyOfficeJWTSecret = true
		next.OnlyOfficeJWTSecret = ""
		return next
	}
	if p.OnlyOfficeJWTSecret != nil && strings.TrimSpace(*p.OnlyOfficeJWTSecret) != "" {
		next.OnlyOfficeJWTSecretInput = strings.TrimSpace(*p.OnlyOfficeJWTSecret)
	}
	return next
}

func (s *Server) handleGetDocumentPreviewSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveDocumentPreviewSettings()
	if err != nil {
		s.fail(w, "could not read document preview settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st.Redacted())
}

func (s *Server) handleSetDocumentPreviewSettings(w http.ResponseWriter, r *http.Request) {
	var in documentPreviewPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveDocumentPreviewSettings()
	if err != nil {
		s.fail(w, "could not read document preview settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeDocumentPreviewPatch(cur, in)
	if err := directory.ValidateDocumentPreviewSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if next.OnlyOfficeEnabled {
		if err := docpreview.ValidateOnlyOfficeURL(next.OnlyOfficeURL, next.OnlyOfficeAllowInternal); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if err := s.dir.SetDocumentPreviewSettings(next); err != nil {
		s.fail(w, "could not save document preview settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveDocumentPreviewSettings()
	if err != nil {
		s.fail(w, "could not read document preview settings", err, http.StatusInternalServerError)
		return
	}
	redacted := saved.Redacted()
	s.auditDocumentPreviewChange(r, claimsOf(r).Login, redacted)
	writeJSON(w, redacted)
}

func (s *Server) auditDocumentPreviewChange(r *http.Request, actor string, st directory.DocumentPreviewSettings) {
	s.auditSettingChangeReq(r, actor, "document_preview_settings", logging.Fields{
		"enabled":                   st.Enabled,
		"max_file_bytes":            st.MaxFileBytes,
		"allow_pdf":                 st.AllowPDF,
		"allow_office":              st.AllowOffice,
		"allow_eml":                 st.AllowEML,
		"allow_calendar_contact":    st.AllowCalendarContact,
		"allow_code":                st.AllowCode,
		"allow_images":              st.AllowImages,
		"max_code_lines":            st.MaxCodeLines,
		"onlyoffice_enabled":        st.OnlyOfficeEnabled,
		"onlyoffice_url":            st.OnlyOfficeURL,
		"onlyoffice_jwt_secret_set": st.OnlyOfficeJWTSecretSet,
		"onlyoffice_allow_internal": st.OnlyOfficeAllowInternal,
	})
}

func (s *Server) readRedactedDocumentPreviewSettings() (any, error) {
	st, found, err := s.dir.GetDocumentPreviewSettings()
	if err != nil {
		return nil, err
	}
	return map[string]any{"configured": found, "value": st.Redacted()}, nil
}

func (s *Server) fillDocumentPreviewSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetDocumentPreviewSettings()
	if !s.noteRead(failed, "documentPreviewSettings", "what.documentPreviewSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultDocumentPreviewSettings()
	}
	data["DocumentPreviewSettings"] = st.Redacted()
	data["DocumentPreviewMaxMB"] = max(1, st.MaxFileBytes>>20)
}

func documentPreviewFromForm(r *http.Request) (directory.DocumentPreviewSettings, bool) {
	maxMB := formInt(r, "max_file_mb")
	if maxMB < 1 || !fitsInBytes(int64(maxMB), 50) {
		return directory.DocumentPreviewSettings{}, false
	}
	st := directory.DocumentPreviewSettings{
		Enabled:                  r.PostFormValue("enabled") != "",
		MaxFileBytes:             maxMB << 20,
		AllowPDF:                 r.PostFormValue("allow_pdf") != "",
		AllowOffice:              r.PostFormValue("allow_office") != "",
		AllowEML:                 r.PostFormValue("allow_eml") != "",
		AllowCalendarContact:     r.PostFormValue("allow_calendar_contact") != "",
		AllowCode:                r.PostFormValue("allow_code") != "",
		AllowImages:              r.PostFormValue("allow_images") != "",
		MaxCodeLines:             formInt(r, "max_code_lines"),
		OnlyOfficeEnabled:        r.PostFormValue("onlyoffice_enabled") != "",
		OnlyOfficeURL:            strings.TrimSpace(r.PostFormValue("onlyoffice_url")),
		OnlyOfficeJWTSecretInput: strings.TrimSpace(r.PostFormValue("onlyoffice_jwt_secret")),
		ClearOnlyOfficeJWTSecret: r.PostFormValue("clear_onlyoffice_jwt_secret") != "",
		OnlyOfficePublicBaseURL:  strings.TrimSpace(r.PostFormValue("onlyoffice_public_base_url")),
		OnlyOfficeAllowInternal:  r.PostFormValue("onlyoffice_allow_internal") != "",
	}
	if err := directory.ValidateDocumentPreviewSettings(st); err != nil {
		return directory.DocumentPreviewSettings{}, false
	}
	if st.OnlyOfficeEnabled {
		if err := docpreview.ValidateOnlyOfficeURL(st.OnlyOfficeURL, st.OnlyOfficeAllowInternal); err != nil {
			return directory.DocumentPreviewSettings{}, false
		}
	}
	return st, true
}

func (s *Server) handleUISaveDocumentPreviewSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := documentPreviewFromForm(r)
	if !valid {
		s.render(w, r, "document-preview-panel", s.limitsPageData(r, errorNotice("limits.docPreviewInvalid")))
		return
	}
	if err := s.dir.SetDocumentPreviewSettings(st); err != nil {
		s.render(w, r, "document-preview-panel", s.limitsPageData(r, s.failNotice("limits.docPreviewFailed", err)))
		return
	}
	saved, err := s.effectiveDocumentPreviewSettings()
	if err != nil {
		s.render(w, r, "document-preview-panel", s.limitsPageData(r, s.failNotice("limits.docPreviewFailed", err)))
		return
	}
	s.auditDocumentPreviewChange(r, cl.Login, saved.Redacted())
	s.render(w, r, "document-preview-panel", s.limitsPageData(r, okNotice("limits.docPreviewSaved")))
}
