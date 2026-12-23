package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ipdefense"
)

// IPDefenseStore is the optional directory capability backing the built-in fail2ban endpoints.
type IPDefenseStore interface {
	GetIPDefenseSettings() (directory.IPDefenseSettings, error)
	SetIPDefenseSettings(s directory.IPDefenseSettings) error
	ListIPDefenseBans(includeExpired bool, nowUnix int64) ([]directory.IPDefenseBan, error)
	GetIPDefenseBan(id int64) (directory.IPDefenseBan, bool, error)
	UpsertIPDefenseBan(in directory.IPDefenseBan) (directory.IPDefenseBan, error)
	DeleteIPDefenseBan(id int64) (directory.IPDefenseBan, bool, error)
	DeleteIPDefenseBanByTarget(raw string) (directory.IPDefenseBan, bool, error)
	ListIPDefenseAllowlist() ([]directory.IPDefenseAllowEntry, error)
	CreateIPDefenseAllowEntry(in directory.IPDefenseAllowEntry) (directory.IPDefenseAllowEntry, error)
	DeleteIPDefenseAllowEntry(id int64) (bool, error)
	ListIPDefenseEvents(f directory.IPDefenseEventFilter) ([]directory.IPDefenseEvent, error)
	GetIPDefenseStats(nowUnix int64) (directory.IPDefenseStats, error)
	PruneIPDefenseData(nowUnix int64) (int64, int64, int64, error)
}

func (s *Server) ipDefenseStore() (IPDefenseStore, bool) {
	st, ok := s.dir.(IPDefenseStore)
	return st, ok
}

func (s *Server) registerIPDefenseRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/ip-defense/settings", s.protect(s.requireSystemRead(s.handleGetIPDefenseSettings)))
	mux.Handle("PUT /admin/ip-defense/settings", s.protect(s.requireSystem(s.handleSetIPDefenseSettings)))
	mux.Handle("GET /admin/ip-defense/stats", s.protect(s.requireSystemRead(s.handleGetIPDefenseStats)))
	mux.Handle("GET /admin/ip-defense/bans", s.protect(s.requireSystemRead(s.handleListIPDefenseBans)))
	mux.Handle("POST /admin/ip-defense/bans", s.protect(s.requireSystem(s.handleCreateIPDefenseBan)))
	mux.Handle("DELETE /admin/ip-defense/bans/{id}", s.protect(s.requireSystem(s.handleDeleteIPDefenseBan)))
	mux.Handle("DELETE /admin/ip-defense/bans", s.protect(s.requireSystem(s.handleDeleteIPDefenseBanByTarget)))
	mux.Handle("GET /admin/ip-defense/allowlist", s.protect(s.requireSystemRead(s.handleListIPDefenseAllowlist)))
	mux.Handle("POST /admin/ip-defense/allowlist", s.protect(s.requireSystem(s.handleCreateIPDefenseAllowEntry)))
	mux.Handle("DELETE /admin/ip-defense/allowlist/{id}", s.protect(s.requireSystem(s.handleDeleteIPDefenseAllowEntry)))
	mux.Handle("GET /admin/ip-defense/events", s.protect(s.requireSystemRead(s.handleListIPDefenseEvents)))
	mux.Handle("POST /admin/ip-defense/prune", s.protect(s.requireSystem(s.handlePruneIPDefense)))
	mux.Handle("POST /admin/ip-defense/test", s.protect(s.requireSystemRead(s.handleTestIPDefense)))

	mux.HandleFunc("GET /admin/ui/ip-defense", s.handleUIIPDefensePage)
	mux.HandleFunc("POST /admin/ui/ip-defense/settings", s.handleUISaveIPDefenseSettings)
	mux.HandleFunc("POST /admin/ui/ip-defense/bans", s.handleUICreateIPDefenseBan)
	mux.HandleFunc("POST /admin/ui/ip-defense/bans/{id}/delete", s.handleUIDeleteIPDefenseBan)
	mux.HandleFunc("POST /admin/ui/ip-defense/allowlist", s.handleUICreateIPDefenseAllow)
	mux.HandleFunc("POST /admin/ui/ip-defense/allowlist/{id}/delete", s.handleUIDeleteIPDefenseAllow)
	mux.HandleFunc("POST /admin/ui/ip-defense/prune", s.handleUIPruneIPDefense)
}

func (s *Server) handleGetIPDefenseSettings(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	cfg, err := st.GetIPDefenseSettings()
	if err != nil {
		s.fail(w, "could not read ip defense settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

type ipDefenseSettingsPatch struct {
	Enabled                  *bool `json:"enabled"`
	AuthFailThreshold        *int  `json:"auth_fail_threshold"`
	RcptEnumThreshold        *int  `json:"rcpt_enum_threshold"`
	VrfyEnumThreshold        *int  `json:"vrfy_enum_threshold"`
	WebEnumThreshold         *int  `json:"web_enum_threshold"`
	WindowSeconds            *int  `json:"window_seconds"`
	BanStep1Seconds          *int  `json:"ban_step1_seconds"`
	BanStep2Seconds          *int  `json:"ban_step2_seconds"`
	BanStep3Seconds          *int  `json:"ban_step3_seconds"`
	BanEscalationWindowHours *int  `json:"ban_escalation_window_hours"`
	TarpitEnabled            *bool `json:"tarpit_enabled"`
	TarpitBaseMS             *int  `json:"tarpit_base_ms"`
	TarpitMaxMS              *int  `json:"tarpit_max_ms"`
	TarpitMaxConcurrent      *int  `json:"tarpit_max_concurrent"`
	ExemptLoopback           *bool `json:"exempt_loopback"`
	ExemptPrivate            *bool `json:"exempt_private"`
	EventRetentionDays       *int  `json:"event_retention_days"`
}

func applyIPDefensePatch(cfg *directory.IPDefenseSettings, p ipDefenseSettingsPatch) {
	setIf(&cfg.Enabled, p.Enabled)
	setIf(&cfg.AuthFailThreshold, p.AuthFailThreshold)
	setIf(&cfg.RcptEnumThreshold, p.RcptEnumThreshold)
	setIf(&cfg.VrfyEnumThreshold, p.VrfyEnumThreshold)
	setIf(&cfg.WebEnumThreshold, p.WebEnumThreshold)
	setIf(&cfg.WindowSeconds, p.WindowSeconds)
	setIf(&cfg.BanStep1Seconds, p.BanStep1Seconds)
	setIf(&cfg.BanStep2Seconds, p.BanStep2Seconds)
	setIf(&cfg.BanStep3Seconds, p.BanStep3Seconds)
	setIf(&cfg.BanEscalationWindowHours, p.BanEscalationWindowHours)
	setIf(&cfg.TarpitEnabled, p.TarpitEnabled)
	setIf(&cfg.TarpitBaseMS, p.TarpitBaseMS)
	setIf(&cfg.TarpitMaxMS, p.TarpitMaxMS)
	setIf(&cfg.TarpitMaxConcurrent, p.TarpitMaxConcurrent)
	setIf(&cfg.ExemptLoopback, p.ExemptLoopback)
	setIf(&cfg.ExemptPrivate, p.ExemptPrivate)
	setIf(&cfg.EventRetentionDays, p.EventRetentionDays)
}

func (s *Server) handleSetIPDefenseSettings(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	cfg, err := st.GetIPDefenseSettings()
	if err != nil {
		s.fail(w, "could not read ip defense settings", err, http.StatusInternalServerError)
		return
	}
	var patch ipDefenseSettingsPatch
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	applyIPDefensePatch(&cfg, patch)
	if err := st.SetIPDefenseSettings(cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.settings", TargetType: "settings", Target: "ip_defense",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": cfg.Enabled, "tarpit_enabled": cfg.TarpitEnabled}),
	})
	updated, uErr := st.GetIPDefenseSettings()
	if uErr != nil {
		writeJSON(w, cfg)
		return
	}
	writeJSON(w, updated)
}

func (s *Server) handleGetIPDefenseStats(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	stats, err := st.GetIPDefenseStats(time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "could not read ip defense stats", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, stats)
}

func (s *Server) handleListIPDefenseBans(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	inc := r.URL.Query().Get("include_expired") == "1" || strings.EqualFold(r.URL.Query().Get("include_expired"), "true")
	bans, err := st.ListIPDefenseBans(inc, time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "could not list ip bans", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"bans": bans})
}

func (s *Server) handleCreateIPDefenseBan(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Target     string `json:"target"`
		TTLSeconds int64  `json:"ttl_seconds"`
		Permanent  bool   `json:"permanent"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	ban, err := s.createManualBan(r, st, req.Target, req.TTLSeconds, req.Permanent, req.Reason)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, ban)
}

func (s *Server) createManualBan(r *http.Request, st IPDefenseStore, target string, ttl int64, permanent bool, reason string) (directory.IPDefenseBan, error) {
	if ttl <= 0 {
		ttl = 3600
	}
	now := time.Now().UTC().Unix()
	expiresAt := now + ttl
	if permanent {
		expiresAt = 0
	}
	actor := adminActorLogin(r)
	ban, err := st.UpsertIPDefenseBan(directory.IPDefenseBan{
		Target:    target,
		Reason:    reason,
		Source:    directory.IPDefenseSourceManual,
		Permanent: permanent,
		ExpiresAt: expiresAt,
		CreatedBy: actor,
	})
	if err != nil {
		return directory.IPDefenseBan{}, err
	}
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.ban", TargetType: "ip", Target: ban.Target,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"permanent": ban.Permanent, "expires_at": ban.ExpiresAt, "reason": ban.Reason}),
	})
	return ban, nil
}

func (s *Server) handleDeleteIPDefenseBan(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		cur, deleted, dErr := st.DeleteIPDefenseBanByTarget(raw)
		if dErr != nil {
			http.Error(w, dErr.Error(), http.StatusBadRequest)
			return
		}
		if !deleted {
			http.Error(w, "ban not found", http.StatusNotFound)
			return
		}
		s.finishUnban(w, r, cur)
		return
	}
	cur, deleted, err := st.DeleteIPDefenseBan(id)
	if err != nil {
		s.fail(w, "could not delete ip ban", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "ban not found", http.StatusNotFound)
		return
	}
	s.finishUnban(w, r, cur)
}

func (s *Server) handleDeleteIPDefenseBanByTarget(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		http.Error(w, "target is required", http.StatusBadRequest)
		return
	}
	cur, deleted, err := st.DeleteIPDefenseBanByTarget(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "ban not found", http.StatusNotFound)
		return
	}
	s.finishUnban(w, r, cur)
}

func (s *Server) emitIPDefenseWebhook(ev directory.WebhookEvent) {
	if em, ok := s.dir.(interface{ EmitWebhookEvent(directory.WebhookEvent) }); ok {
		em.EmitWebhookEvent(ev)
	}
}

func (s *Server) finishUnban(w http.ResponseWriter, r *http.Request, cur directory.IPDefenseBan) {
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.unban", TargetType: "ip", Target: cur.Target,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"id": cur.ID}),
	})
	s.emitIPDefenseWebhook(directory.WebhookEvent{
		EventType: directory.WebhookEventSecurityIPUnbanned,
		Data:      map[string]any{"target": cur.Target, "id": cur.ID},
	})
	writeJSON(w, map[string]any{"deleted": true, "target": cur.Target, "id": cur.ID})
}

func (s *Server) handleListIPDefenseAllowlist(w http.ResponseWriter, _ *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	items, err := st.ListIPDefenseAllowlist()
	if err != nil {
		s.fail(w, "could not list allowlist", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"allowlist": items})
}

func (s *Server) handleCreateIPDefenseAllowEntry(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		Target string `json:"target"`
		Note   string `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	entry, err := st.CreateIPDefenseAllowEntry(directory.IPDefenseAllowEntry{
		Target:    req.Target,
		Note:      req.Note,
		CreatedBy: adminActorLogin(r),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.allowlist_add", TargetType: "ip", Target: entry.Target,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"note": entry.Note}),
	})
	w.WriteHeader(http.StatusCreated)
	writeJSON(w, entry)
}

func (s *Server) handleDeleteIPDefenseAllowEntry(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	deleted, err := st.DeleteIPDefenseAllowEntry(id)
	if err != nil {
		s.fail(w, "could not delete allowlist entry", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "allowlist entry not found", http.StatusNotFound)
		return
	}
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.allowlist_delete", TargetType: "ip", Target: strconv.FormatInt(id, 10),
	})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleListIPDefenseEvents(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 {
		limit = 100
	}
	offset, err := strconv.Atoi(q.Get("offset"))
	if err != nil || offset < 0 {
		offset = 0
	}
	items, err := st.ListIPDefenseEvents(directory.IPDefenseEventFilter{
		ClientKey: q.Get("ip"),
		Protocol:  q.Get("protocol"),
		Kind:      q.Get("kind"),
		Action:    q.Get("action"),
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		s.fail(w, "could not list ip defense events", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"events": items})
}

func (s *Server) handlePruneIPDefense(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	bans, counters, events, err := st.PruneIPDefenseData(time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "could not prune ip defense data", err, http.StatusInternalServerError)
		return
	}
	refreshIPDefenseEngine()
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "ip_defense.prune", TargetType: "settings", Target: "ip_defense",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"bans": bans, "counters": counters, "events": events}),
	})
	writeJSON(w, map[string]any{"bans_removed": bans, "counters_removed": counters, "events_removed": events})
}

func (s *Server) handleTestIPDefense(w http.ResponseWriter, r *http.Request) {
	st, ok := s.ipDefenseStore()
	if !ok {
		http.Error(w, "ip defense unavailable", http.StatusNotImplemented)
		return
	}
	var req struct {
		IP   string `json:"ip"`
		Kind string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	addr, valid := directory.ParseIPAddr(req.IP)
	if !valid {
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}
	res, err := evaluateIPDefenseDryRun(st, addr.String(), req.Kind)
	if err != nil {
		s.fail(w, "could not evaluate ip", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func evaluateIPDefenseDryRun(st IPDefenseStore, ipStr, kind string) (ipdefense.Decision, error) {
	cfg, err := st.GetIPDefenseSettings()
	if err != nil {
		return ipdefense.Decision{}, err
	}
	allow, err := st.ListIPDefenseAllowlist()
	if err != nil {
		return ipdefense.Decision{}, err
	}
	if exempt, why := directory.IsIPExempt(ipStr, cfg, allow); exempt {
		return ipdefense.Decision{Allowed: true, Exempt: true, ExemptReason: why}, nil
	}
	bans, err := st.ListIPDefenseBans(false, time.Now().UTC().Unix())
	if err != nil {
		return ipdefense.Decision{}, err
	}
	if dec, matched := matchDryRunBan(bans, ipStr); matched {
		return dec, nil
	}
	return ipdefense.Decision{Allowed: true, TarpitDelayMS: dryRunBaseTarpitMS(cfg, kind)}, nil
}

func matchDryRunBan(bans []directory.IPDefenseBan, ipStr string) (ipdefense.Decision, bool) {
	for i := range bans {
		if directory.TargetMatchesIP(bans[i].Target, ipStr) {
			return ipdefense.Decision{
				Allowed: false, Blocked: true, MatchedTarget: bans[i].Target,
				Reason: bans[i].Reason, EscalationLevel: bans[i].EscalationLevel,
				ExpiresAt: bans[i].ExpiresAt, Permanent: bans[i].Permanent,
			}, true
		}
	}
	return ipdefense.Decision{}, false
}

func dryRunBaseTarpitMS(cfg directory.IPDefenseSettings, kind string) int64 {
	if cfg.Enabled && cfg.TarpitEnabled && cfg.TarpitBaseMS > 0 && kind != "" {
		return int64(cfg.TarpitBaseMS)
	}
	return 0
}

func refreshIPDefenseEngine() {
	if eng := ipdefense.Global(); eng != nil {
		eng.Refresh()
	}
}

func adminActorLogin(r *http.Request) string {
	cl, ok := r.Context().Value(ctxKey{}).(claims)
	if !ok {
		return "admin"
	}
	return cl.Login
}
