package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

// VERPBounceStore is the optional directory capability backing VERP bounce hygiene endpoints.
type VERPBounceStore interface {
	GetVERPBounceSettings() (directory.VERPBounceSettings, bool, error)
	SetVERPBounceSettings(s directory.VERPBounceSettings) error
	ListVERPBounceEvents(sourceType, sourceAddr, recipient string, limit int) ([]directory.VERPBounceEvent, error)
	ListVERPMemberStates(sourceType, sourceAddr string, mutedOnly bool, limit int) ([]directory.VERPMemberState, error)
	SetVERPMemberMuted(sourceType, sourceAddr, recipient string, muted bool, nowUnix int64) (bool, error)
	ResetVERPMemberState(sourceType, sourceAddr, recipient string, nowUnix int64) (bool, error)
	PruneVERPData(nowUnix, eventCutoff int64) (prunedEnvelopes, prunedEvents int64, err error)
}

func (s *Server) verpBounceStore() (VERPBounceStore, bool) {
	st, ok := s.dir.(VERPBounceStore)
	return st, ok
}

func (s *Server) registerVERPBounceRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/verp-bounce/settings", s.protect(s.requireSystemRead(s.handleGetVERPSettings)))
	mux.Handle("PUT /admin/verp-bounce/settings", s.protect(s.requireSystem(s.handleSetVERPSettings)))
	mux.Handle("GET /admin/verp-bounce/events", s.protect(s.requireSystemRead(s.handleListVERPEvents)))
	mux.Handle("GET /admin/verp-bounce/members", s.protect(s.requireSystemRead(s.handleListVERPMembers)))
	mux.Handle("POST /admin/verp-bounce/members/mute", s.protect(s.requireSystem(s.handleMuteVERPMember)))
	mux.Handle("POST /admin/verp-bounce/members/reset", s.protect(s.requireSystem(s.handleResetVERPMember)))
	mux.Handle("POST /admin/verp-bounce/prune", s.protect(s.requireSystem(s.handlePruneVERP)))

	mux.HandleFunc("GET /admin/ui/verp-bounce", s.handleUIVERPBouncePage)
	mux.HandleFunc("POST /admin/ui/verp-bounce/settings", s.handleUISaveVERPSettings)
	mux.HandleFunc("POST /admin/ui/verp-bounce/members/mute", s.handleUIMuteVERPMember)
	mux.HandleFunc("POST /admin/ui/verp-bounce/members/reset", s.handleUIResetVERPMember)
	mux.HandleFunc("POST /admin/ui/verp-bounce/prune", s.handleUIPruneVERP)
}

func (s *Server) handleGetVERPSettings(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetVERPBounceSettings()
	if err != nil {
		s.fail(w, "could not read VERP settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type verpSettingsPatch struct {
	Enabled             *bool   `json:"enabled"`
	HardBounceThreshold *int    `json:"hard_bounce_threshold"`
	WindowDays          *int    `json:"window_days"`
	TokenTTLDays        *int    `json:"token_ttl_days"`
	DefaultAction       *string `json:"default_action"`
	NotifyListOwner     *bool   `json:"notify_list_owner"`
	SuppressMailMerge   *bool   `json:"suppress_mail_merge"`
	EventRetentionDays  *int    `json:"event_retention_days"`
}

func applyVERPSettingsPatch(cfg *directory.VERPBounceSettings, patch verpSettingsPatch) {
	setIf(&cfg.Enabled, patch.Enabled)
	setIf(&cfg.HardBounceThreshold, patch.HardBounceThreshold)
	setIf(&cfg.WindowDays, patch.WindowDays)
	setIf(&cfg.TokenTTLDays, patch.TokenTTLDays)
	setIf(&cfg.DefaultAction, patch.DefaultAction)
	setIf(&cfg.NotifyListOwner, patch.NotifyListOwner)
	setIf(&cfg.SuppressMailMerge, patch.SuppressMailMerge)
	setIf(&cfg.EventRetentionDays, patch.EventRetentionDays)
}

func (s *Server) handleSetVERPSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetVERPBounceSettings()
	if err != nil {
		s.fail(w, "could not read VERP settings", err, http.StatusInternalServerError)
		return
	}
	var patch verpSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	applyVERPSettingsPatch(&cfg, patch)
	if err := st.SetVERPBounceSettings(cfg); err != nil {
		s.fail(w, "invalid VERP settings", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mail", Action: "verp.settings", TargetType: "settings", Target: "verp_bounce",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": cfg.Enabled, "threshold": cfg.HardBounceThreshold, "action": cfg.DefaultAction}),
	})
	updated, _, uErr := st.GetVERPBounceSettings()
	if uErr != nil {
		writeJSON(w, cfg)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleListVERPEvents(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	items, err := st.ListVERPBounceEvents(q.Get("source_type"), q.Get("source_addr"), q.Get("recipient"), queryLimit(q.Get("limit"), 100))
	if err != nil {
		s.fail(w, "could not list VERP events", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.VERPBounceEvent{}
	}
	writeJSON(w, map[string]any{"events": items})
}

func (s *Server) handleListVERPMembers(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	mutedOnly := parseBoolParam(q.Get("muted_only"))
	items, err := st.ListVERPMemberStates(q.Get("source_type"), q.Get("source_addr"), mutedOnly, queryLimit(q.Get("limit"), 200))
	if err != nil {
		s.fail(w, "could not list VERP members", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.VERPMemberState{}
	}
	writeJSON(w, map[string]any{"members": items})
}

type verpMemberMuteReq struct {
	SourceType string `json:"source_type"`
	SourceAddr string `json:"source_addr"`
	Recipient  string `json:"recipient"`
	Muted      *bool  `json:"muted"`
}

func (s *Server) handleMuteVERPMember(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	var req verpMemberMuteReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	muted := true
	if req.Muted != nil {
		muted = *req.Muted
	}
	if _, err := st.SetVERPMemberMuted(req.SourceType, req.SourceAddr, req.Recipient, muted, time.Now().UTC().Unix()); err != nil {
		s.fail(w, "could not update VERP member mute state", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mail", Action: "verp.member_mute", TargetType: "verp_member", Target: strings.ToLower(strings.TrimSpace(req.Recipient)),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"source_type": req.SourceType, "source_addr": req.SourceAddr, "muted": muted}),
	})
	writeJSON(w, map[string]any{"updated": true, "source_type": strings.ToLower(strings.TrimSpace(req.SourceType)), "source_addr": strings.ToLower(strings.TrimSpace(req.SourceAddr)), "recipient": strings.ToLower(strings.TrimSpace(req.Recipient)), "muted": muted})
}

type verpMemberResetReq struct {
	SourceType string `json:"source_type"`
	SourceAddr string `json:"source_addr"`
	Recipient  string `json:"recipient"`
}

func (s *Server) handleResetVERPMember(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	var req verpMemberResetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	reset, err := st.ResetVERPMemberState(req.SourceType, req.SourceAddr, req.Recipient, time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "could not reset VERP member state", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mail", Action: "verp.member_reset", TargetType: "verp_member", Target: strings.ToLower(strings.TrimSpace(req.Recipient)),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"source_type": req.SourceType, "source_addr": req.SourceAddr, "reset": reset}),
	})
	writeJSON(w, map[string]any{"reset": reset})
}

func (s *Server) handlePruneVERP(w http.ResponseWriter, r *http.Request) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetVERPBounceSettings()
	if err != nil {
		s.fail(w, "could not read VERP settings", err, http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.EventRetentionDays) * 24 * time.Hour).Unix()
	envCount, evCount, err := st.PruneVERPData(now.Unix(), cutoff)
	if err != nil {
		s.fail(w, "could not prune VERP data", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mail", Action: "verp.prune", TargetType: "settings", Target: "verp_bounce",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"pruned_envelopes": envCount, "pruned_events": evCount}),
	})
	writeJSON(w, map[string]any{"pruned_envelopes": envCount, "pruned_events": evCount})
}

func (s *Server) handleUIVERPBouncePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiRequireCapPage(s.isSystemReadAdmin, w, r); !ok {
		return
	}
	s.renderVERPBouncePage(w, r, panelNotice{})
}

func (s *Server) renderVERPBouncePage(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	data := map[string]any{
		"Nav":    "verpBounce",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
		"System": s.uiCallerIsSystemAdmin(r),
	}
	if cfg, _, err := st.GetVERPBounceSettings(); err == nil {
		data["Settings"] = cfg
	} else {
		data["Settings"] = directory.DefaultVERPBounceSettings()
		data["Error"] = "verpBounce.loadFailed"
	}
	if members, err := st.ListVERPMemberStates("", "", false, 100); err == nil {
		data["Members"] = members
	}
	if events, err := st.ListVERPBounceEvents("", "", "", 50); err == nil {
		data["Events"] = events
	}
	s.render(w, r, "verp_bounce.html", data)
}

func (s *Server) handleUISaveVERPSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	cfg := directory.VERPBounceSettings{
		Enabled:             r.PostFormValue("enabled") == "1",
		HardBounceThreshold: formIntDefault(r, "hard_bounce_threshold", 3),
		WindowDays:          formIntDefault(r, "window_days", 30),
		TokenTTLDays:        formIntDefault(r, "token_ttl_days", 14),
		DefaultAction:       strings.TrimSpace(r.PostFormValue("default_action")),
		NotifyListOwner:     r.PostFormValue("notify_list_owner") == "1",
		SuppressMailMerge:   r.PostFormValue("suppress_mail_merge") == "1",
		EventRetentionDays:  formIntDefault(r, "event_retention_days", 90),
	}
	if err := st.SetVERPBounceSettings(cfg); err != nil {
		s.renderVERPBouncePage(w, r, errorNotice("verpBounce.saveFailed"))
		return
	}
	s.renderVERPBouncePage(w, r, okNotice("verpBounce.settingsSaved"))
}

func (s *Server) handleUIMuteVERPMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	muted := r.PostFormValue("muted") == "1"
	if _, err := st.SetVERPMemberMuted(r.PostFormValue("source_type"), r.PostFormValue("source_addr"), r.PostFormValue("recipient"), muted, time.Now().UTC().Unix()); err != nil {
		s.renderVERPBouncePage(w, r, errorNotice("verpBounce.actionFailed"))
		return
	}
	s.renderVERPBouncePage(w, r, okNotice("verpBounce.memberUpdated"))
}

func (s *Server) handleUIResetVERPMember(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	if _, err := st.ResetVERPMemberState(r.PostFormValue("source_type"), r.PostFormValue("source_addr"), r.PostFormValue("recipient"), time.Now().UTC().Unix()); err != nil {
		s.renderVERPBouncePage(w, r, errorNotice("verpBounce.actionFailed"))
		return
	}
	s.renderVERPBouncePage(w, r, okNotice("verpBounce.memberReset"))
}

func (s *Server) handleUIPruneVERP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.verpBounceStore()
	if !ok {
		http.Error(w, "verp bounce hygiene unavailable", http.StatusNotImplemented)
		return
	}
	cfg, _, err := st.GetVERPBounceSettings()
	if err != nil {
		s.renderVERPBouncePage(w, r, errorNotice("verpBounce.actionFailed"))
		return
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.EventRetentionDays) * 24 * time.Hour).Unix()
	if _, _, err := st.PruneVERPData(now.Unix(), cutoff); err != nil {
		s.renderVERPBouncePage(w, r, errorNotice("verpBounce.actionFailed"))
		return
	}
	s.renderVERPBouncePage(w, r, okNotice("verpBounce.pruned"))
}

func queryLimit(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return fallback
	}
	if n > 500 {
		return 500
	}
	return n
}

func parseBoolParam(raw string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && b
}
