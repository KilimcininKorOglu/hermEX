package admin

import (
	"encoding/json"
	"net/http"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

func (s *Server) registerMilterRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/milter/settings", s.protect(s.requireSystemRead(s.handleGetMilterSettings)))
	mux.Handle("PUT /admin/milter/settings", s.protect(s.requireSystem(s.handlePutMilterSettings)))
	mux.Handle("GET /admin/milter/filters", s.protect(s.requireSystemRead(s.handleListMilterFilters)))
	mux.Handle("POST /admin/milter/filters", s.protect(s.requireSystem(s.handleCreateMilterFilter)))
	mux.Handle("GET /admin/milter/filters/{id}", s.protect(s.requireSystemRead(s.handleGetMilterFilter)))
	mux.Handle("PUT /admin/milter/filters/{id}", s.protect(s.requireSystem(s.handleUpdateMilterFilter)))
	mux.Handle("DELETE /admin/milter/filters/{id}", s.protect(s.requireSystem(s.handleDeleteMilterFilter)))

	mux.HandleFunc("GET /admin/ui/milter", s.handleUIMilterPage)
	mux.HandleFunc("POST /admin/ui/milter/settings", s.handleUISaveMilterSettings)
	mux.HandleFunc("POST /admin/ui/milter/filters", s.handleUICreateMilterFilter)
	mux.HandleFunc("POST /admin/ui/milter/filters/{id}/toggle", s.handleUIToggleMilterFilter)
	mux.HandleFunc("POST /admin/ui/milter/filters/{id}/delete", s.handleUIDeleteMilterFilter)
}

func (s *Server) handleGetMilterSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetMilterServerSettings()
	if err != nil {
		s.fail(w, "could not read Milter server settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.DefaultMilterServerSettings()
	}
	writeJSON(w, directory.NormalizeMilterServerSettings(cfg))
}

func (s *Server) handlePutMilterSettings(w http.ResponseWriter, r *http.Request) {
	var cfg directory.MilterServerSettings
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cfg = directory.NormalizeMilterServerSettings(cfg)
	if err := s.dir.SetMilterServerSettings(cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "milter_server.settings.update", logging.Fields{
		"enabled": cfg.Enabled, "allowed_cidrs": len(cfg.AllowedCIDRs),
		"antispam": cfg.RunAntispam, "antivirus": cfg.RunAntivirus,
		"dlp": cfg.RunDLP, "antibec": cfg.RunAntiBEC, "transport_rules": cfg.RunTransportRules,
	})
	writeJSON(w, cfg)
}

func (s *Server) handleListMilterFilters(w http.ResponseWriter, r *http.Request) {
	items, err := s.dir.ListMilterFilters()
	if err != nil {
		s.fail(w, "could not list Milter filters", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.MilterFilter{}
	}
	writeJSON(w, map[string]any{"filters": items})
}

func (s *Server) handleGetMilterFilter(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "milter filter id")
	if !ok {
		return
	}
	item, found, err := s.dir.GetMilterFilter(id)
	if err != nil {
		s.fail(w, "could not load Milter filter", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "Milter filter not found", http.StatusNotFound)
		return
	}
	writeJSON(w, item)
}

func (s *Server) handleCreateMilterFilter(w http.ResponseWriter, r *http.Request) {
	var in directory.MilterFilterInput
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeMilterFilterInput(in)
	if err := directory.ValidateMilterFilterInput(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	created, err := s.dir.CreateMilterFilter(in)
	if err != nil {
		s.fail(w, "could not create Milter filter", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "milter_filter.create", logging.Fields{
		"id": created.ID, "name": created.Name, "network": created.Network, "address": created.Address,
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateMilterFilter(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "milter filter id")
	if !ok {
		return
	}
	var in directory.MilterFilterInput
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeMilterFilterInput(in)
	if err := directory.ValidateMilterFilterInput(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	updated, found, err := s.dir.UpdateMilterFilter(id, in)
	if err != nil {
		s.fail(w, "could not update Milter filter", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "Milter filter not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "milter_filter.update", logging.Fields{
		"id": updated.ID, "name": updated.Name, "enabled": updated.Enabled,
	})
	writeJSON(w, updated)
}

func (s *Server) handleDeleteMilterFilter(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "milter filter id")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteMilterFilter(id)
	if err != nil {
		s.fail(w, "could not delete Milter filter", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "Milter filter not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "milter_filter.delete", logging.Fields{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) milterPageData(r *http.Request, cl claims, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{
		"Nav":        "milter",
		"CSRF":       csrfCookieValue(r),
		"Notice":     notice,
		"System":     s.isSystemAdmin(cl.UserID),
		"AllActions": directory.AllMilterActions,
		"ReadFailed": failed,
		"Filters":    []directory.MilterFilter{},
	}
	cfg, found, err := s.dir.GetMilterServerSettings()
	if s.noteRead(failed, "milterSettings", "what.milterSettings", err) {
		if !found {
			cfg = directory.DefaultMilterServerSettings()
		}
		data["Settings"] = directory.NormalizeMilterServerSettings(cfg)
		data["AllowedCIDRsText"] = strings.Join(cfg.AllowedCIDRs, ", ")
	}
	filters, ferr := s.dir.ListMilterFilters()
	if s.noteRead(failed, "milterFilters", "what.milterFilters", ferr) {
		if filters == nil {
			filters = []directory.MilterFilter{}
		}
		data["Filters"] = filters
	}
	return data
}

func (s *Server) handleUIMilterPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	if !s.isSystemReadAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.render(w, r, "milter.html", s.milterPageData(r, cl, panelNotice{}))
}

func (s *Server) handleUISaveMilterSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, errorNotice("milter.saveFailed")))
		return
	}
	cfg := directory.NormalizeMilterServerSettings(directory.MilterServerSettings{
		Enabled:           formChecked(r, "enabled"),
		AllowedCIDRs:      parseLMTPCIDRList(r.PostFormValue("allowed_cidrs")),
		RunAntispam:       formChecked(r, "run_antispam"),
		RunAntivirus:      formChecked(r, "run_antivirus"),
		RunDLP:            formChecked(r, "run_dlp"),
		RunAntiBEC:        formChecked(r, "run_antibec"),
		RunTransportRules: formChecked(r, "run_transport_rules"),
	})
	if err := s.dir.SetMilterServerSettings(cfg); err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, s.failNotice("milter.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "milter_server.settings.update", logging.Fields{"enabled": cfg.Enabled})
	s.render(w, r, "milter-panel", s.milterPageData(r, cl, okNotice("milter.settingsSaved")))
}

func parseUIMilterFilterForm(r *http.Request) directory.MilterFilterInput {
	actions := r.PostForm["allowed_actions"]
	if len(actions) == 0 {
		if raw := strings.TrimSpace(r.PostFormValue("allowed_actions_csv")); raw != "" {
			actions = splitCSVList(raw)
		}
	}
	return directory.NormalizeMilterFilterInput(directory.MilterFilterInput{
		Name:            strings.TrimSpace(r.PostFormValue("name")),
		Network:         strings.TrimSpace(r.PostFormValue("network")),
		Address:         strings.TrimSpace(r.PostFormValue("address")),
		Priority:        formInt(r, "priority"),
		TimeoutMS:       formInt(r, "timeout_ms"),
		FailMode:        strings.TrimSpace(r.PostFormValue("fail_mode")),
		ApplyInbound:    formChecked(r, "apply_inbound"),
		ApplySubmission: formChecked(r, "apply_submission"),
		Enabled:         formChecked(r, "enabled"),
		AllowedActions:  actions,
		Notes:           strings.TrimSpace(r.PostFormValue("notes")),
	})
}

func (s *Server) handleUICreateMilterFilter(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, errorNotice("milter.filterSaveFailed")))
		return
	}
	in := parseUIMilterFilterForm(r)
	if _, err := s.dir.CreateMilterFilter(in); err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, s.failNotice("milter.filterSaveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "milter_filter.create", logging.Fields{"name": in.Name, "address": in.Address})
	s.render(w, r, "milter-panel", s.milterPageData(r, cl, okNotice("milter.filterCreated")))
}

func (s *Server) handleUIToggleMilterFilter(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "milter filter id")
	if !idOK {
		return
	}
	cur, found, err := s.dir.GetMilterFilter(id)
	if err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, s.failNotice("milter.filterSaveFailed", err)))
		return
	}
	if !found {
		http.Error(w, "Milter filter not found", http.StatusNotFound)
		return
	}
	in := directory.MilterFilterInput{
		Name: cur.Name, Network: cur.Network, Address: cur.Address, Priority: cur.Priority,
		TimeoutMS: cur.TimeoutMS, FailMode: cur.FailMode, ApplyInbound: cur.ApplyInbound,
		ApplySubmission: cur.ApplySubmission, Enabled: !cur.Enabled,
		AllowedActions: cur.AllowedActions, Notes: cur.Notes,
	}
	if _, _, uerr := s.dir.UpdateMilterFilter(id, in); uerr != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, s.failNotice("milter.filterSaveFailed", uerr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "milter_filter.update", logging.Fields{"id": id, "enabled": in.Enabled})
	s.render(w, r, "milter-panel", s.milterPageData(r, cl, okNotice("milter.filterUpdated")))
}

func (s *Server) handleUIDeleteMilterFilter(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "milter filter id")
	if !idOK {
		return
	}
	if _, err := s.dir.DeleteMilterFilter(id); err != nil {
		s.render(w, r, "milter-panel", s.milterPageData(r, cl, s.failNotice("milter.filterDeleteFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "milter_filter.delete", logging.Fields{"id": id})
	s.render(w, r, "milter-panel", s.milterPageData(r, cl, okNotice("milter.filterDeleted")))
}
