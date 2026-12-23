package admin

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (s *Server) handleUIIPDefensePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiRequireCapPage(s.isSystemReadAdmin, w, r); !ok {
		return
	}
	s.renderIPDefensePage(w, r, panelNotice{})
}

func (s *Server) renderIPDefensePage(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	data, ok := s.buildIPDefensePageData(r, notice)
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	s.render(w, r, "ip_defense.html", data)
}

func (s *Server) buildIPDefensePageData(r *http.Request, notice panelNotice) (map[string]any, bool) {
	st, ok := s.ipDefenseStore()
	if !ok {
		return nil, false
	}
	now := time.Now().UTC().Unix()
	data := map[string]any{
		"Nav":    "ipDefense",
		"CSRF":   csrfCookieValue(r),
		"Notice": notice,
		"System": s.uiCallerIsSystemAdmin(r),
	}
	if cfg, err := st.GetIPDefenseSettings(); err == nil {
		data["Settings"] = cfg
	} else {
		data["Settings"] = directory.DefaultIPDefenseSettings()
		data["Error"] = "ipDefense.loadFailed"
	}
	if stats, err := st.GetIPDefenseStats(now); err == nil {
		data["Stats"] = stats
	}
	if bans, err := st.ListIPDefenseBans(false, now); err == nil {
		data["Bans"] = bans
	}
	if allow, err := st.ListIPDefenseAllowlist(); err == nil {
		data["Allowlist"] = allow
	}
	if events, err := st.ListIPDefenseEvents(directory.IPDefenseEventFilter{Limit: 100}); err == nil {
		data["Events"] = formatIPDefenseEvents(events)
	}
	return data, true
}

type ipDefenseEventView struct {
	directory.IPDefenseEvent
	Time stamp
}

func formatIPDefenseEvents(items []directory.IPDefenseEvent) []ipDefenseEventView {
	out := make([]ipDefenseEventView, 0, len(items))
	for i := range items {
		t := time.Unix(items[i].OccurredAt, 0).UTC()
		out = append(out, ipDefenseEventView{
			IPDefenseEvent: items[i],
			Time: stamp{
				ISO:   t.Format(time.RFC3339),
				Short: t.Format("2006-01-02 15:04:05"),
				Full:  t.Format(time.RFC1123),
			},
		})
	}
	return out
}

func (s *Server) uiCallerIsSystemAdmin(r *http.Request) bool {
	cl, ok := s.uiClaims(r)
	if !ok {
		return false
	}
	return s.isSystemAdmin(cl.UserID)
}

func (s *Server) handleUISaveIPDefenseSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.renderIPDefenseSettingsPanel(w, r, errorNotice("ipDefense.invalidSettings"))
		return
	}
	cfg := parseIPDefenseSettingsForm(r)
	if err := st.SetIPDefenseSettings(cfg); err != nil {
		s.renderIPDefenseSettingsPanel(w, r, errorNotice("ipDefense.invalidSettings"))
		return
	}
	refreshIPDefenseEngine()
	s.renderIPDefenseSettingsPanel(w, r, okNotice("ipDefense.settingsSaved"))
}

func parseIPDefenseSettingsForm(r *http.Request) directory.IPDefenseSettings {
	return directory.IPDefenseSettings{
		Enabled:                  r.PostFormValue("enabled") == "1",
		AuthFailThreshold:        formInt(r, "auth_fail_threshold"),
		RcptEnumThreshold:        formInt(r, "rcpt_enum_threshold"),
		VrfyEnumThreshold:        formInt(r, "vrfy_enum_threshold"),
		WebEnumThreshold:         formInt(r, "web_enum_threshold"),
		WindowSeconds:            formInt(r, "window_seconds"),
		BanStep1Seconds:          formInt(r, "ban_step1_seconds"),
		BanStep2Seconds:          formInt(r, "ban_step2_seconds"),
		BanStep3Seconds:          formInt(r, "ban_step3_seconds"),
		BanEscalationWindowHours: formInt(r, "ban_escalation_window_hours"),
		TarpitEnabled:            r.PostFormValue("tarpit_enabled") == "1",
		TarpitBaseMS:             formInt(r, "tarpit_base_ms"),
		TarpitMaxMS:              formInt(r, "tarpit_max_ms"),
		TarpitMaxConcurrent:      formInt(r, "tarpit_max_concurrent"),
		ExemptLoopback:           r.PostFormValue("exempt_loopback") == "1",
		ExemptPrivate:            r.PostFormValue("exempt_private") == "1",
		EventRetentionDays:       formInt(r, "event_retention_days"),
	}
}

func (s *Server) renderIPDefenseSettingsPanel(w http.ResponseWriter, r *http.Request, notice panelNotice) {
	data, ok := s.buildIPDefensePageData(r, notice)
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	s.render(w, r, "ip-defense-settings-panel", data)
}

func (s *Server) handleUICreateIPDefenseBan(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	target := strings.TrimSpace(r.PostFormValue("target"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	permanent := r.PostFormValue("permanent") == "1"
	ttl := int64(formInt(r, "ttl_seconds"))
	if _, err := s.createManualBan(r, st, target, ttl, permanent, reason); err != nil {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.banFailed"))
		return
	}
	s.renderIPDefensePage(w, r, okNotice("ipDefense.banAdded"))
}

func (s *Server) handleUIDeleteIPDefenseBan(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.invalidID"))
		return
	}
	cur, deleted, err := st.DeleteIPDefenseBan(id)
	if err != nil || !deleted {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.unbanFailed"))
		return
	}
	refreshIPDefenseEngine()
	s.emitIPDefenseWebhook(directory.WebhookEvent{
		EventType: directory.WebhookEventSecurityIPUnbanned,
		Data:      map[string]any{"target": cur.Target, "id": cur.ID},
	})
	s.renderIPDefensePage(w, r, okNotice("ipDefense.banRemoved"))
}

func (s *Server) handleUICreateIPDefenseAllow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	target := strings.TrimSpace(r.PostFormValue("target"))
	note := strings.TrimSpace(r.PostFormValue("note"))
	if _, err := st.CreateIPDefenseAllowEntry(directory.IPDefenseAllowEntry{
		Target:    target,
		Note:      note,
		CreatedBy: adminActorLogin(r),
	}); err != nil {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.allowFailed"))
		return
	}
	refreshIPDefenseEngine()
	s.renderIPDefensePage(w, r, okNotice("ipDefense.allowAdded"))
}

func (s *Server) handleUIDeleteIPDefenseAllow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.invalidID"))
		return
	}
	deleted, err := st.DeleteIPDefenseAllowEntry(id)
	if err != nil || !deleted {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.allowDeleteFailed"))
		return
	}
	refreshIPDefenseEngine()
	s.renderIPDefensePage(w, r, okNotice("ipDefense.allowRemoved"))
}

func (s *Server) handleUIPruneIPDefense(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	if _, _, _, err := st.PruneIPDefenseData(time.Now().UTC().Unix()); err != nil {
		s.renderIPDefensePage(w, r, errorNotice("ipDefense.pruneFailed"))
		return
	}
	refreshIPDefenseEngine()
	s.renderIPDefensePage(w, r, okNotice("ipDefense.pruned"))
}
