package admin

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
)

func (s *Server) registerMobileConfigRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/mobileconfig/settings", s.protect(s.requireSystem(s.handleGetMobileConfigSettings)))
	mux.Handle("PUT /admin/mobileconfig/settings", s.protect(s.requireSystem(s.handleSetMobileConfigSettings)))
	mux.HandleFunc("POST /admin/ui/mobileconfig/settings", s.handleUISaveMobileConfigSettings)
}

func (s *Server) handleGetMobileConfigSettings(w http.ResponseWriter, r *http.Request) {
	cfg, found, err := s.dir.GetMobileConfigSettings()
	if err != nil {
		s.fail(w, "could not read mobileconfig settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cfg = directory.MobileConfigSettings{AllowUnsigned: false}
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetMobileConfigSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AllowUnsigned *bool `json:"allow_unsigned"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetMobileConfigSettings()
	if err != nil {
		s.fail(w, "could not read mobileconfig settings", err, http.StatusInternalServerError)
		return
	}
	if !found {
		cur = directory.MobileConfigSettings{}
	}
	if req.AllowUnsigned != nil {
		cur.AllowUnsigned = *req.AllowUnsigned
	}
	if err := s.dir.SetMobileConfigSettings(cur); err != nil {
		s.fail(w, "could not save mobileconfig settings", err, http.StatusInternalServerError)
		return
	}
	if saved, ok, gErr := s.dir.GetMobileConfigSettings(); gErr == nil && ok {
		cur = saved
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "system", Action: "mobile_config.settings.update", TargetType: "mobileconfig", Target: "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"allow_unsigned": cur.AllowUnsigned}),
	})
	writeJSON(w, cur)
}

func (s *Server) fillMobileConfigSettings(data map[string]any, failed readFailures) {
	cfg, found, err := s.dir.GetMobileConfigSettings()
	if !s.noteRead(failed, "mobileconfig", "what.mobileconfigSettings", err) {
		return
	}
	if !found {
		cfg = directory.MobileConfigSettings{AllowUnsigned: false}
	}
	data["MobileConfigAllowUnsigned"] = cfg.AllowUnsigned
}

func (s *Server) handleUISaveMobileConfigSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	cfg := directory.MobileConfigSettings{
		AllowUnsigned: formChecked(r, "allow_unsigned"),
	}
	if err := s.dir.SetMobileConfigSettings(cfg); err != nil {
		s.render(w, r, "mobileconfig-panel", s.settingsPageData(r, s.failNotice("mobileconfig.saveFailed", err)))
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "system", Action: "mobile_config.settings.update", TargetType: "mobileconfig", Target: "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"allow_unsigned": cfg.AllowUnsigned}),
	})
	s.render(w, r, "mobileconfig-panel", s.settingsPageData(r, okNotice("mobileconfig.saved")))
}
