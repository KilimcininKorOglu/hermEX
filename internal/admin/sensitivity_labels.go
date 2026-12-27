package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

// SensitivityLabelStore is the optional directory capability backing classification endpoints.
type SensitivityLabelStore interface {
	GetSensitivityLabelSettings() (directory.SensitivityLabelSettings, bool, error)
	SetSensitivityLabelSettings(s directory.SensitivityLabelSettings) error
	ListSensitivityLabels() ([]directory.SensitivityLabel, error)
	GetSensitivityLabel(id int64) (directory.SensitivityLabel, bool, error)
	GetSensitivityLabelByUUID(uuid string) (directory.SensitivityLabel, bool, error)
	CreateSensitivityLabel(in directory.SensitivityLabel) (directory.SensitivityLabel, error)
	UpdateSensitivityLabel(in directory.SensitivityLabel) (directory.SensitivityLabel, bool, error)
	DeleteSensitivityLabel(id int64) (bool, error)
}

func (s *Server) sensitivityLabelStore() (SensitivityLabelStore, bool) {
	st, ok := s.dir.(SensitivityLabelStore)
	return st, ok
}

func (s *Server) registerSensitivityLabelRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/sensitivity-labels/settings", s.protect(s.requireSystemRead(s.handleGetSensitivitySettings)))
	mux.Handle("PUT /admin/sensitivity-labels/settings", s.protect(s.requireSystem(s.handleSetSensitivitySettings)))
	mux.Handle("GET /admin/sensitivity-labels", s.protect(s.requireSystemRead(s.handleListSensitivityLabels)))
	mux.Handle("POST /admin/sensitivity-labels", s.protect(s.requireSystem(s.handleCreateSensitivityLabel)))
	mux.Handle("PUT /admin/sensitivity-labels/{id}", s.protect(s.requireSystem(s.handleUpdateSensitivityLabel)))
	mux.Handle("DELETE /admin/sensitivity-labels/{id}", s.protect(s.requireSystem(s.handleDeleteSensitivityLabel)))

	mux.HandleFunc("GET /admin/ui/sensitivity-labels", s.handleUISensitivityLabelsPage)
	mux.HandleFunc("POST /admin/ui/sensitivity-labels/settings", s.handleUISaveSensitivitySettings)
	mux.HandleFunc("POST /admin/ui/sensitivity-labels", s.handleUICreateSensitivityLabel)
	mux.HandleFunc("POST /admin/ui/sensitivity-labels/{id}/delete", s.handleUIDeleteSensitivityLabel)
	s.registerSensitivityAutoLabelRoutes(mux)
}

func (s *Server) handleGetSensitivitySettings(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetSensitivityLabelSettings()
	if err != nil {
		s.fail(w, "could not read sensitivity settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type sensitivitySettingsPatch struct {
	Enabled            *bool   `json:"enabled"`
	RequireLabel       *bool   `json:"require_label"`
	DefaultLabelID     *string `json:"default_label_id"`
	AutoEncryptEnabled *bool   `json:"auto_encrypt_enabled"`
}

func (s *Server) handleSetSensitivitySettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetSensitivityLabelSettings()
	if err != nil {
		s.fail(w, "could not read sensitivity settings", err, http.StatusInternalServerError)
		return
	}
	var patch sensitivitySettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	setIf(&cfg.Enabled, patch.Enabled)
	setIf(&cfg.RequireLabel, patch.RequireLabel)
	setIf(&cfg.DefaultLabelID, patch.DefaultLabelID)
	setIf(&cfg.AutoEncryptEnabled, patch.AutoEncryptEnabled)
	if err := st.SetSensitivityLabelSettings(cfg); err != nil {
		s.fail(w, "invalid sensitivity settings", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "sensitivity.settings", TargetType: "settings", Target: "sensitivity_labels",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": cfg.Enabled, "require_label": cfg.RequireLabel}),
	})
	updated, _, uErr := st.GetSensitivityLabelSettings()
	if uErr != nil {
		writeJSON(w, cfg)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleListSensitivityLabels(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	items, err := st.ListSensitivityLabels()
	if err != nil {
		s.fail(w, "could not list sensitivity labels", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"labels": items})
}

type sensitivityLabelCreateReq struct {
	LabelUUID        string `json:"label_uuid"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Level            int    `json:"level"`
	Color            string `json:"color"`
	MAPISensitivity  int    `json:"mapi_sensitivity"`
	IRMTemplateUUID  string `json:"irm_template_uuid"`
	AutoEncryptMode  string `json:"auto_encrypt_mode"`
	WatermarkEnabled bool   `json:"watermark_enabled"`
	WatermarkText    string `json:"watermark_text"`
	ExternalPolicy   string `json:"external_policy"`
	Enabled          *bool  `json:"enabled"`
	SortOrder        int    `json:"sort_order"`
}

func (s *Server) handleCreateSensitivityLabel(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	var req sensitivityLabelCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	in := directory.SensitivityLabel{
		LabelUUID:        req.LabelUUID,
		Name:             req.Name,
		Description:      req.Description,
		Level:            req.Level,
		Color:            req.Color,
		MAPISensitivity:  req.MAPISensitivity,
		IRMTemplateUUID:  req.IRMTemplateUUID,
		AutoEncryptMode:  req.AutoEncryptMode,
		WatermarkEnabled: req.WatermarkEnabled,
		WatermarkText:    req.WatermarkText,
		ExternalPolicy:   req.ExternalPolicy,
		Enabled:          enabled,
		SortOrder:        req.SortOrder,
	}
	created, err := st.CreateSensitivityLabel(in)
	if err != nil {
		s.fail(w, "invalid sensitivity label", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "sensitivity.label_create", TargetType: "sensitivity_label", Target: created.LabelUUID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": created.Name, "level": created.Level}),
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

type sensitivityLabelPatch struct {
	Name             *string `json:"name"`
	Description      *string `json:"description"`
	Level            *int    `json:"level"`
	Color            *string `json:"color"`
	MAPISensitivity  *int    `json:"mapi_sensitivity"`
	IRMTemplateUUID  *string `json:"irm_template_uuid"`
	AutoEncryptMode  *string `json:"auto_encrypt_mode"`
	WatermarkEnabled *bool   `json:"watermark_enabled"`
	WatermarkText    *string `json:"watermark_text"`
	ExternalPolicy   *string `json:"external_policy"`
	Enabled          *bool   `json:"enabled"`
	SortOrder        *int    `json:"sort_order"`
}

func applySensitivityLabelPatch(cur *directory.SensitivityLabel, p sensitivityLabelPatch) {
	setIf(&cur.Name, p.Name)
	setIf(&cur.Description, p.Description)
	setIf(&cur.Level, p.Level)
	setIf(&cur.Color, p.Color)
	setIf(&cur.MAPISensitivity, p.MAPISensitivity)
	setIf(&cur.IRMTemplateUUID, p.IRMTemplateUUID)
	setIf(&cur.AutoEncryptMode, p.AutoEncryptMode)
	setIf(&cur.WatermarkEnabled, p.WatermarkEnabled)
	setIf(&cur.WatermarkText, p.WatermarkText)
	setIf(&cur.ExternalPolicy, p.ExternalPolicy)
	setIf(&cur.Enabled, p.Enabled)
	setIf(&cur.SortOrder, p.SortOrder)
}

func (s *Server) handleUpdateSensitivityLabel(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	cur, found, err := st.GetSensitivityLabel(id)
	if err != nil {
		s.fail(w, "could not read sensitivity label", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "label not found", http.StatusNotFound)
		return
	}
	var patch sensitivityLabelPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	applySensitivityLabelPatch(&cur, patch)
	updated, okUpd, err := st.UpdateSensitivityLabel(cur)
	if err != nil {
		s.fail(w, "invalid sensitivity label", err, http.StatusBadRequest)
		return
	}
	if !okUpd {
		http.Error(w, "label not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "sensitivity.label_update", TargetType: "sensitivity_label", Target: updated.LabelUUID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"name": updated.Name, "level": updated.Level}),
	})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteSensitivityLabel(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	deleted, err := st.DeleteSensitivityLabel(id)
	if errors.Is(err, directory.ErrBuiltinSensitivityLabel) {
		http.Error(w, "built-in sensitivity label cannot be deleted", http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, "could not delete sensitivity label", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "label not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "sensitivity.label_delete", TargetType: "sensitivity_label", Target: strconv.FormatInt(id, 10),
	})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleUISensitivityLabelsPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiRequireCapPage(s.isSystemReadAdmin, w, r); !ok {
		return
	}
	s.renderSensitivityPage(w, r, panelNotice{})
}

func (s *Server) renderSensitivityPage(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	data := map[string]any{
		"Nav":    "sensitivityLabels",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
		"System": s.uiCallerIsSystemAdmin(r),
	}
	if cfg, _, err := st.GetSensitivityLabelSettings(); err == nil {
		data["Settings"] = cfg
	} else {
		data["Settings"] = directory.DefaultSensitivityLabelSettings()
		data["Error"] = "sensitivityLabels.loadFailed"
	}
	var loadedLabels []directory.SensitivityLabel
	if items, err := st.ListSensitivityLabels(); err == nil {
		loadedLabels = items
		data["Labels"] = items
	}
	s.populateSensitivityAutoRules(r, data, loadedLabels)
	s.render(w, r, "sensitivity_labels.html", data)
}

func (s *Server) handleUISaveSensitivitySettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	cfg := directory.SensitivityLabelSettings{
		Enabled:            r.PostFormValue("enabled") == "1",
		RequireLabel:       r.PostFormValue("require_label") == "1",
		DefaultLabelID:     strings.TrimSpace(r.PostFormValue("default_label_id")),
		AutoEncryptEnabled: r.PostFormValue("auto_encrypt_enabled") == "1",
	}
	if err := st.SetSensitivityLabelSettings(cfg); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.saveFailed"))
		return
	}
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.settingsSaved"))
}

func (s *Server) handleUICreateSensitivityLabel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	in := directory.SensitivityLabel{
		Name:             strings.TrimSpace(r.PostFormValue("name")),
		Description:      strings.TrimSpace(r.PostFormValue("description")),
		Level:            formInt(r, "level"),
		Color:            strings.TrimSpace(r.PostFormValue("color")),
		MAPISensitivity:  formInt(r, "mapi_sensitivity"),
		AutoEncryptMode:  strings.TrimSpace(r.PostFormValue("auto_encrypt_mode")),
		ExternalPolicy:   strings.TrimSpace(r.PostFormValue("external_policy")),
		WatermarkEnabled: r.PostFormValue("watermark_enabled") == "1",
		WatermarkText:    strings.TrimSpace(r.PostFormValue("watermark_text")),
		SortOrder:        formInt(r, "sort_order"),
		Enabled:          true,
	}
	if _, err := st.CreateSensitivityLabel(in); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.createFailed"))
		return
	}
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.created"))
}

func (s *Server) handleUIDeleteSensitivityLabel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.deleteFailed"))
		return
	}
	if _, err := st.DeleteSensitivityLabel(id); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.deleteFailed"))
		return
	}
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.deleted"))
}
