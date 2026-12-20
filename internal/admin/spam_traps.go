package admin

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (s *Server) registerSpamTrapRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/spam-traps/settings", s.protect(s.requireSystem(s.handleGetSpamTrapSettings)))
	mux.Handle("PUT /admin/spam-traps/settings", s.protect(s.requireSystem(s.handleSetSpamTrapSettings)))
	mux.Handle("GET /admin/spam-traps", s.protect(http.HandlerFunc(s.handleListSpamTraps)))
	mux.Handle("POST /admin/spam-traps", s.protect(http.HandlerFunc(s.handleCreateSpamTrap)))
	mux.Handle("GET /admin/spam-traps/hits", s.protect(http.HandlerFunc(s.handleListSpamTrapHits)))
	mux.Handle("GET /admin/spam-traps/stats", s.protect(http.HandlerFunc(s.handleGetSpamTrapStats)))
	mux.Handle("GET /admin/spam-traps/blocked-ips", s.protect(s.requireSystem(s.handleListSpamTrapBlockedIPs)))
	mux.Handle("POST /admin/spam-traps/blocked-ips", s.protect(s.requireSystem(s.handleBlockSpamTrapIP)))
	mux.Handle("DELETE /admin/spam-traps/blocked-ips/{ip}", s.protect(s.requireSystem(s.handleUnblockSpamTrapIP)))
	mux.Handle("POST /admin/spam-traps/prune", s.protect(s.requireSystem(s.handlePruneSpamTraps)))
	mux.Handle("POST /admin/spam-traps/test", s.protect(http.HandlerFunc(s.handleTestSpamTrap)))
	mux.Handle("GET /admin/spam-traps/{id}", s.protect(http.HandlerFunc(s.handleGetSpamTrap)))
	mux.Handle("PUT /admin/spam-traps/{id}", s.protect(http.HandlerFunc(s.handleUpdateSpamTrap)))
	mux.Handle("DELETE /admin/spam-traps/{id}", s.protect(http.HandlerFunc(s.handleDeleteSpamTrap)))

	mux.HandleFunc("GET /admin/ui/spam-traps", s.handleUISpamTrapsPage)
	mux.HandleFunc("POST /admin/ui/spam-traps/settings", s.handleUISaveSpamTrapSettings)
	mux.HandleFunc("POST /admin/ui/spam-traps", s.handleUICreateSpamTrap)
	mux.HandleFunc("POST /admin/ui/spam-traps/{id}/toggle", s.handleUIToggleSpamTrap)
	mux.HandleFunc("POST /admin/ui/spam-traps/{id}/delete", s.handleUIDeleteSpamTrap)
	mux.HandleFunc("POST /admin/ui/spam-traps/blocked-ips", s.handleUIBlockSpamTrapIP)
	mux.HandleFunc("POST /admin/ui/spam-traps/blocked-ips/unblock", s.handleUIUnblockSpamTrapIP)
	mux.HandleFunc("POST /admin/ui/spam-traps/prune", s.handleUIPruneSpamTraps)
}

type spamTrapSettingsInput struct {
	Enabled              *bool    `json:"enabled,omitempty"`
	DefaultSMTPAction    *string  `json:"default_smtp_action,omitempty"`
	DropMixedRecipients  *bool    `json:"drop_mixed_recipients,omitempty"`
	AutoTrainBayes       *bool    `json:"auto_train_bayes,omitempty"`
	BayesWeight          *int     `json:"bayes_weight,omitempty"`
	BayesDedupHours      *int     `json:"bayes_dedup_hours,omitempty"`
	AutoBlockIP          *bool    `json:"auto_block_ip,omitempty"`
	BlockIPThreshold     *int     `json:"block_ip_threshold,omitempty"`
	BlockIPTTLHours      *int     `json:"block_ip_ttl_hours,omitempty"`
	AutoBlockDomain      *bool    `json:"auto_block_domain,omitempty"`
	BlockDomainThreshold *int     `json:"block_domain_threshold,omitempty"`
	BlockWindowMinutes   *int     `json:"block_window_minutes,omitempty"`
	ProtectFreeProviders *bool    `json:"protect_free_providers,omitempty"`
	ExemptIPs            []string `json:"exempt_ips,omitempty"`
	ExemptDomains        []string `json:"exempt_domains,omitempty"`
	AlertTargetIDs       []int64  `json:"alert_target_ids,omitempty"`
	HitRetentionDays     *int     `json:"hit_retention_days,omitempty"`
}

func mergeSpamTrapSettings(cur directory.SpamTrapSettings, in spamTrapSettingsInput) directory.SpamTrapSettings {
	next := cur
	next.Enabled = pickBool(in.Enabled, cur.Enabled)
	next.DropMixedRecipients = pickBool(in.DropMixedRecipients, cur.DropMixedRecipients)
	next.AutoTrainBayes = pickBool(in.AutoTrainBayes, cur.AutoTrainBayes)
	next.AutoBlockIP = pickBool(in.AutoBlockIP, cur.AutoBlockIP)
	next.AutoBlockDomain = pickBool(in.AutoBlockDomain, cur.AutoBlockDomain)
	next.ProtectFreeProviders = pickBool(in.ProtectFreeProviders, cur.ProtectFreeProviders)
	if in.DefaultSMTPAction != nil {
		next.DefaultSMTPAction = *in.DefaultSMTPAction
	}
	applySpamTrapIntFields(&next, in)
	if in.ExemptIPs != nil {
		next.ExemptIPs = in.ExemptIPs
	}
	if in.ExemptDomains != nil {
		next.ExemptDomains = in.ExemptDomains
	}
	if in.AlertTargetIDs != nil {
		next.AlertTargetIDs = in.AlertTargetIDs
	}
	return next
}

func applySpamTrapIntFields(next *directory.SpamTrapSettings, in spamTrapSettingsInput) {
	if in.BayesWeight != nil {
		next.BayesWeight = *in.BayesWeight
	}
	if in.BayesDedupHours != nil {
		next.BayesDedupHours = *in.BayesDedupHours
	}
	if in.BlockIPThreshold != nil {
		next.BlockIPThreshold = *in.BlockIPThreshold
	}
	if in.BlockIPTTLHours != nil {
		next.BlockIPTTLHours = *in.BlockIPTTLHours
	}
	if in.BlockDomainThreshold != nil {
		next.BlockDomainThreshold = *in.BlockDomainThreshold
	}
	if in.BlockWindowMinutes != nil {
		next.BlockWindowMinutes = *in.BlockWindowMinutes
	}
	if in.HitRetentionDays != nil {
		next.HitRetentionDays = *in.HitRetentionDays
	}
}

func (s *Server) handleGetSpamTrapSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.fail(w, "could not load spam trap settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, cfg)
}

func (s *Server) handleSetSpamTrapSettings(w http.ResponseWriter, r *http.Request) {
	var in spamTrapSettingsInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cur, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.fail(w, "could not load spam trap settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeSpamTrapSettings(cur, in)
	if err := s.dir.SetSpamTrapSettings(next); err != nil {
		s.fail(w, "invalid spam trap settings", err, http.StatusBadRequest)
		return
	}
	saved, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.fail(w, "could not reload spam trap settings", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap_settings.update", TargetType: "spam_trap_settings", Target: "global",
	})
	writeJSON(w, saved)
}

func (s *Server) handleListSpamTraps(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	list, err := s.dir.ListSpamTraps(all, domIDs)
	if err != nil {
		s.fail(w, "could not list spam traps", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

type createSpamTrapInput struct {
	Address    string `json:"address"`
	TrapType   string `json:"trap_type,omitempty"`
	SMTPAction string `json:"smtp_action,omitempty"`
	Enabled    *bool  `json:"enabled,omitempty"`
	Note       string `json:"note,omitempty"`
}

func (s *Server) handleCreateSpamTrap(w http.ResponseWriter, r *http.Request) {
	var in createSpamTrapInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cl := claimsOf(r)
	domName := domainFromAddress(in.Address)
	if domName == "" {
		http.Error(w, "invalid spam trap address", http.StatusBadRequest)
		return
	}
	domID, found, err := s.findDomainIDByName(domName)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "domain not found", http.StatusBadRequest)
		return
	}
	if !s.canWriteSpamTrapDomain(cl.UserID, domID) {
		http.Error(w, "forbidden: insufficient privileges for domain", http.StatusForbidden)
		return
	}
	created, err := s.dir.CreateSpamTrap(directory.SpamTrap{
		Address: in.Address, TrapType: in.TrapType, SMTPAction: in.SMTPAction,
		Enabled: pickBool(in.Enabled, true), Note: in.Note, CreatedBy: cl.Login,
	})
	if err != nil {
		s.fail(w, err.Error(), err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.create", TargetType: "spam_trap", Target: created.Address, DomainID: created.DomainID,
	})
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleGetSpamTrap(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid spam trap id", http.StatusBadRequest)
		return
	}
	trap, found, err := s.dir.GetSpamTrap(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "spam trap not found", http.StatusNotFound)
		return
	}
	if !s.canReadSpamTrapDomain(claimsOf(r).UserID, trap.DomainID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	writeJSON(w, trap)
}

type updateSpamTrapInput struct {
	TrapType   *string `json:"trap_type,omitempty"`
	SMTPAction *string `json:"smtp_action,omitempty"`
	Enabled    *bool   `json:"enabled,omitempty"`
	Note       *string `json:"note,omitempty"`
}

func (s *Server) handleUpdateSpamTrap(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid spam trap id", http.StatusBadRequest)
		return
	}
	var in updateSpamTrapInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetSpamTrap(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "spam trap not found", http.StatusNotFound)
		return
	}
	if !s.canWriteSpamTrapDomain(claimsOf(r).UserID, cur.DomainID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	next := mergeSpamTrapUpdate(cur, in)
	saved, ok, err := s.dir.UpdateSpamTrap(next)
	if err != nil {
		s.fail(w, err.Error(), err, http.StatusBadRequest)
		return
	}
	if !ok {
		http.Error(w, "spam trap not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.update", TargetType: "spam_trap", Target: saved.Address, DomainID: saved.DomainID,
	})
	writeJSON(w, saved)
}

func mergeSpamTrapUpdate(cur directory.SpamTrap, in updateSpamTrapInput) directory.SpamTrap {
	next := cur
	if in.TrapType != nil {
		next.TrapType = *in.TrapType
	}
	if in.SMTPAction != nil {
		next.SMTPAction = *in.SMTPAction
	}
	if in.Enabled != nil {
		next.Enabled = *in.Enabled
	}
	if in.Note != nil {
		next.Note = *in.Note
	}
	return next
}

func (s *Server) handleDeleteSpamTrap(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid spam trap id", http.StatusBadRequest)
		return
	}
	cur, found, err := s.dir.GetSpamTrap(id)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "spam trap not found", http.StatusNotFound)
		return
	}
	if !s.canWriteSpamTrapDomain(claimsOf(r).UserID, cur.DomainID) {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteSpamTrap(id)
	if err != nil {
		s.fail(w, "could not delete spam trap", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "spam trap not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.delete", TargetType: "spam_trap", Target: cur.Address, DomainID: cur.DomainID,
	})
	writeJSON(w, map[string]any{"deleted": true, "id": id})
}

func (s *Server) handleListSpamTrapHits(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	trapID, err := parseOptionalPosInt(q.Get("trap_id"))
	if err != nil {
		http.Error(w, "invalid trap_id", http.StatusBadRequest)
		return
	}
	limit, err := parseOptionalPosInt(q.Get("limit"))
	if err != nil {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	hits, err := s.dir.ListSpamTrapHits(directory.SpamTrapHitFilter{
		AllScopes: all, DomainIDs: domIDs, TrapID: int64(trapID),
		RemoteIP: q.Get("remote_ip"), SenderDomain: q.Get("sender_domain"),
		Limit: limit,
	})
	if err != nil {
		s.fail(w, "could not list spam trap hits", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, hits)
}

func (s *Server) handleGetSpamTrapStats(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	hours := 24
	if raw := strings.TrimSpace(r.URL.Query().Get("hours")); raw != "" {
		parsed, pErr := strconv.Atoi(raw)
		if pErr != nil || parsed <= 0 || parsed > 8760 {
			http.Error(w, "invalid hours", http.StatusBadRequest)
			return
		}
		hours = parsed
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Unix()
	stats, err := s.dir.GetSpamTrapStats(all, domIDs, since)
	if err != nil {
		s.fail(w, "could not compute spam trap stats", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, stats)
}

func (s *Server) handleListSpamTrapBlockedIPs(w http.ResponseWriter, r *http.Request) {
	includeExpired := r.URL.Query().Get("include_expired") == "1" || r.URL.Query().Get("include_expired") == "true"
	list, err := s.dir.ListSpamTrapBlockedIPs(includeExpired, time.Now().UTC().Unix())
	if err != nil {
		s.fail(w, "could not list blocked IPs", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, list)
}

type blockSpamTrapIPInput struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason,omitempty"`
	TTLHours int    `json:"ttl_hours,omitempty"`
}

func (s *Server) handleBlockSpamTrapIP(w http.ResponseWriter, r *http.Request) {
	var in blockSpamTrapIPInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		http.Error(w, "invalid IP address", http.StatusBadRequest)
		return
	}
	cleanIP := addr.Unmap().String()
	if addr.Unmap().IsLoopback() {
		http.Error(w, "refusing to block loopback address", http.StatusBadRequest)
		return
	}
	if in.TTLHours < 0 || in.TTLHours > 8760 {
		http.Error(w, "ttl_hours must be between 0 and 8760", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC().Unix()
	var expiresAt int64
	if in.TTLHours > 0 {
		expiresAt = now + int64(in.TTLHours)*3600
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = "manual block"
	}
	if err := s.dir.UpsertSpamTrapBlockedIP(directory.SpamTrapBlockedIP{
		IP: cleanIP, Reason: reason, HitCount: 1, FirstHitAt: now, LastHitAt: now, ExpiresAt: expiresAt, CreatedBy: claimsOf(r).Login,
	}); err != nil {
		s.fail(w, "could not block IP", err, http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.ip_block", TargetType: "ip", Target: cleanIP,
	})
	writeJSONStatus(w, http.StatusCreated, map[string]any{"ip": cleanIP, "expires_at": expiresAt, "reason": reason})
}

func (s *Server) handleUnblockSpamTrapIP(w http.ResponseWriter, r *http.Request) {
	rawIP, err := url.PathUnescape(r.PathValue("ip"))
	if err != nil {
		http.Error(w, "invalid IP address", http.StatusBadRequest)
		return
	}
	deleted, err := s.dir.DeleteSpamTrapBlockedIP(rawIP)
	if err != nil {
		s.fail(w, "invalid IP address", err, http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "blocked IP not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.ip_unblock", TargetType: "ip", Target: rawIP,
	})
	writeJSON(w, map[string]any{"deleted": true, "ip": rawIP})
}

func (s *Server) handlePruneSpamTraps(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.fail(w, "could not load spam trap settings", err, http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.HitRetentionDays) * 24 * time.Hour).Unix()
	expiredIPs, prunedHits, err := s.dir.PruneSpamTrapData(now.Unix(), cutoff)
	if err != nil {
		s.fail(w, "could not prune spam trap data", err, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.prune", TargetType: "spam_trap_settings", Target: "global",
	})
	writeJSON(w, map[string]any{"expired_ips": expiredIPs, "pruned_hits": prunedHits})
}

type testSpamTrapInput struct {
	Address  string `json:"address"`
	RemoteIP string `json:"remote_ip,omitempty"`
	MailFrom string `json:"mail_from,omitempty"`
}

func (s *Server) handleTestSpamTrap(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	var in testSpamTrapInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	res, status, errMsg := s.evaluateSpamTrapDryRun(all, domIDs, in)
	if errMsg != "" {
		http.Error(w, errMsg, status)
		return
	}
	writeJSON(w, res)
}

func (s *Server) evaluateSpamTrapDryRun(all bool, domIDs []int64, in testSpamTrapInput) (map[string]any, int, string) {
	cfg, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		return nil, http.StatusInternalServerError, "could not load spam trap settings"
	}
	out := map[string]any{"enabled": cfg.Enabled, "matched_trap": false, "ip_blocked": false, "would_action": "deliver"}
	if !cfg.Enabled {
		return out, http.StatusOK, ""
	}
	checkDryRunIP(s, cfg, in.RemoteIP, out)
	if trap, found, tErr := s.dir.LookupActiveSpamTrap(in.Address); tErr == nil && found && (all || slices.Contains(domIDs, trap.DomainID)) {
		act := trap.SMTPAction
		if act == "" {
			act = cfg.DefaultSMTPAction
		}
		out["matched_trap"] = true
		out["trap_id"] = trap.ID
		out["trap_type"] = trap.TrapType
		out["would_action"] = act
		out["would_train_bayes"] = cfg.AutoTrainBayes
	}
	senderDom := domainFromAddress(in.MailFrom)
	if senderDom != "" {
		out["free_provider"] = directory.IsSpamTrapFreeProvider(senderDom)
		out["domain_exempt"] = directory.IsSpamTrapDomainExempt(senderDom, cfg.ExemptDomains)
	}
	return out, http.StatusOK, ""
}

func checkDryRunIP(s *Server, cfg directory.SpamTrapSettings, ip string, out map[string]any) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" {
		return
	}
	if directory.IsSpamTrapIPExempt(cleanIP, cfg.ExemptIPs) {
		out["ip_exempt"] = true
		return
	}
	if blk, blocked, bErr := s.dir.IsSpamTrapIPBlocked(cleanIP, time.Now().UTC().Unix()); bErr == nil && blocked {
		out["ip_blocked"] = true
		out["ip_block_reason"] = blk.Reason
		out["would_action"] = directory.SpamTrapActionReject
	}
}

func (s *Server) canReadSpamTrapDomain(userID, domainID int64) bool {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(userID)
	if err != nil || !allowed {
		return false
	}
	return all || slices.Contains(domIDs, domainID)
}

func (s *Server) canWriteSpamTrapDomain(userID, domainID int64) bool {
	all, domIDs, _, allowed, err := s.callerAntiBECWriteScope(userID)
	if err != nil || !allowed {
		return false
	}
	return all || slices.Contains(domIDs, domainID)
}

func (s *Server) findDomainIDByName(name string) (int64, bool, error) {
	clean := strings.ToLower(strings.TrimSpace(name))
	list, err := s.dir.ListDomains()
	if err != nil {
		return 0, false, err
	}
	for i := range list {
		if strings.ToLower(list[i].Name) == clean {
			return list[i].ID, true, nil
		}
	}
	return 0, false, nil
}

func domainFromAddress(addr string) string {
	clean := strings.ToLower(strings.TrimSpace(addr))
	_, dom, ok := strings.Cut(clean, "@")
	if !ok {
		return ""
	}
	return dom
}

func parseOptionalPosInt(raw string) (int, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(clean)
	if err != nil || v <= 0 {
		return 0, strconv.ErrSyntax
	}
	return v, nil
}
