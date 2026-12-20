package admin

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (s *Server) handleUISpamTrapsPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	data, allowed, err := s.buildSpamTrapPageData(r, cl, "", "")
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "spam_traps.html", data)
}

func (s *Server) buildSpamTrapPageData(r *http.Request, cl claims, noticeKey, errKey string) (map[string]any, bool, error) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(cl.UserID)
	if err != nil || !allowed {
		return nil, allowed, err
	}
	wAll, _, _, canWrite, err := s.callerAntiBECWriteScope(cl.UserID)
	if err != nil {
		return nil, true, err
	}
	cfg, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		return nil, true, err
	}
	traps, err := s.dir.ListSpamTraps(all, domIDs)
	if err != nil {
		return nil, true, err
	}
	hits, err := s.dir.ListSpamTrapHits(directory.SpamTrapHitFilter{AllScopes: all, DomainIDs: domIDs, Limit: 50})
	if err != nil {
		return nil, true, err
	}
	since := time.Now().UTC().Add(-24 * time.Hour).Unix()
	stats, err := s.dir.GetSpamTrapStats(all, domIDs, since)
	if err != nil {
		return nil, true, err
	}
	var blockedIPs []directory.SpamTrapBlockedIP
	if s.isSystemReadAdmin(cl.UserID) {
		blockedIPs, err = s.dir.ListSpamTrapBlockedIPs(false, time.Now().UTC().Unix())
		if err != nil {
			return nil, true, err
		}
	}
	return map[string]any{
		"Nav": "spamTraps", "CSRF": csrfCookieValue(r),
		"IsSysAdmin": s.isSystemAdmin(cl.UserID), "CanWrite": canWrite, "CanWriteAll": wAll,
		"Settings": cfg, "Traps": traps, "Hits": hits, "Stats": stats, "BlockedIPs": blockedIPs,
		"Notice": noticeKey, "Error": errKey,
	}, true, nil
}

func (s *Server) renderSpamTrapUI(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string) {
	data, allowed, err := s.buildSpamTrapPageData(r, cl, noticeKey, errKey)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "spam_traps.html", data)
}

func (s *Server) handleUISaveSpamTrapSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cur, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.saveFailed")
		return
	}
	next, err := parseSpamTrapSettingsForm(r, cur)
	if err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidSettings")
		return
	}
	if err := s.dir.SetSpamTrapSettings(next); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidSettings")
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap_settings.update", TargetType: "spam_trap_settings", Target: "global",
	})
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.settingsSaved", "")
}

func parseSpamTrapSettingsForm(r *http.Request, cur directory.SpamTrapSettings) (directory.SpamTrapSettings, error) {
	next := cur
	next.Enabled = r.FormValue("enabled") == "1"
	next.DefaultSMTPAction = r.FormValue("default_smtp_action")
	next.DropMixedRecipients = r.FormValue("drop_mixed_recipients") == "1"
	next.AutoTrainBayes = r.FormValue("auto_train_bayes") == "1"
	next.AutoBlockIP = r.FormValue("auto_block_ip") == "1"
	next.AutoBlockDomain = r.FormValue("auto_block_domain") == "1"
	next.ProtectFreeProviders = r.FormValue("protect_free_providers") == "1"
	next.ExemptIPs = splitLinesOrCommas(r.FormValue("exempt_ips"))
	next.ExemptDomains = splitLinesOrCommas(r.FormValue("exempt_domains"))
	if err := parseSpamTrapFormInts(r, &next); err != nil {
		return next, err
	}
	return next, nil
}

func parseSpamTrapFormInts(r *http.Request, next *directory.SpamTrapSettings) error {
	fields := []struct {
		key string
		dst *int
	}{
		{"bayes_weight", &next.BayesWeight},
		{"bayes_dedup_hours", &next.BayesDedupHours},
		{"block_ip_threshold", &next.BlockIPThreshold},
		{"block_ip_ttl_hours", &next.BlockIPTTLHours},
		{"block_domain_threshold", &next.BlockDomainThreshold},
		{"block_window_minutes", &next.BlockWindowMinutes},
		{"hit_retention_days", &next.HitRetentionDays},
	}
	for i := range fields {
		raw := strings.TrimSpace(r.FormValue(fields[i].key))
		if raw == "" {
			continue
		}
		v, err := strconv.Atoi(raw)
		if err != nil {
			return err
		}
		*fields[i].dst = v
	}
	return nil
}

func (s *Server) handleUICreateSpamTrap(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	addr := strings.TrimSpace(r.FormValue("address"))
	domID, found, err := s.findDomainIDByName(domainFromAddress(addr))
	if err != nil || !found || !s.canWriteSpamTrapDomain(cl.UserID, domID) {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.createFailed")
		return
	}
	created, err := s.dir.CreateSpamTrap(directory.SpamTrap{
		Address: addr, TrapType: r.FormValue("trap_type"), SMTPAction: r.FormValue("smtp_action"),
		Enabled: r.FormValue("enabled") != "0", Note: r.FormValue("note"), CreatedBy: cl.Login,
	})
	if err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.createFailed")
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "security", Action: "spam_trap.create", TargetType: "spam_trap", Target: created.Address, DomainID: created.DomainID,
	})
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.trapCreated", "")
}

func (s *Server) handleUIToggleSpamTrap(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidTrap")
		return
	}
	cur, found, err := s.dir.GetSpamTrap(id)
	if err != nil || !found || !s.canWriteSpamTrapDomain(cl.UserID, cur.DomainID) {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidTrap")
		return
	}
	cur.Enabled = !cur.Enabled
	if _, _, err := s.dir.UpdateSpamTrap(cur); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.saveFailed")
		return
	}
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.trapUpdated", "")
}

func (s *Server) handleUIDeleteSpamTrap(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidTrap")
		return
	}
	cur, found, err := s.dir.GetSpamTrap(id)
	if err != nil || !found || !s.canWriteSpamTrapDomain(cl.UserID, cur.DomainID) {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidTrap")
		return
	}
	if _, err := s.dir.DeleteSpamTrap(id); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.saveFailed")
		return
	}
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.trapDeleted", "")
}

func (s *Server) handleUIBlockSpamTrapIP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("ip")))
	if err != nil || addr.Unmap().IsLoopback() {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidIP")
		return
	}
	ttl, err := parseOptionalPosInt(r.FormValue("ttl_hours"))
	if err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidIP")
		return
	}
	now := time.Now().UTC().Unix()
	var exp int64
	if ttl > 0 {
		exp = now + int64(ttl)*3600
	}
	if err := s.dir.UpsertSpamTrapBlockedIP(directory.SpamTrapBlockedIP{
		IP: addr.Unmap().String(), Reason: strings.TrimSpace(r.FormValue("reason")),
		HitCount: 1, FirstHitAt: now, LastHitAt: now, ExpiresAt: exp, CreatedBy: cl.Login,
	}); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidIP")
		return
	}
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.ipBlocked", "")
}

func (s *Server) handleUIUnblockSpamTrapIP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, err := s.dir.DeleteSpamTrapBlockedIP(r.FormValue("ip")); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.invalidIP")
		return
	}
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.ipUnblocked", "")
}

func (s *Server) handleUIPruneSpamTraps(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.spamTrapUIActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cfg, err := s.dir.GetSpamTrapSettings()
	if err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.saveFailed")
		return
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.HitRetentionDays) * 24 * time.Hour).Unix()
	if _, _, err := s.dir.PruneSpamTrapData(now.Unix(), cutoff); err != nil {
		s.renderSpamTrapUI(w, r, cl, "", "spamTrapUi.saveFailed")
		return
	}
	s.renderSpamTrapUI(w, r, cl, "spamTrapUi.pruned", "")
}

func (s *Server) spamTrapUIActionAuth(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, false
	}
	if !validFormOrHeaderCSRF(r) {
		http.Error(w, "invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}
