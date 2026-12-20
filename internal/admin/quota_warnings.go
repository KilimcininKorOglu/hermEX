package admin

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/systpl"
)

func (s *Server) registerQuotaWarningRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/quota-warnings/policies", s.protect(http.HandlerFunc(s.handleListQuotaWarningPolicies)))
	mux.Handle("PUT /admin/quota-warnings/policies", s.protect(http.HandlerFunc(s.handleUpsertQuotaWarningPolicy)))
	mux.Handle("DELETE /admin/quota-warnings/policies/{scope}/{id}", s.protect(http.HandlerFunc(s.handleDeleteQuotaWarningPolicy)))
	mux.Handle("GET /admin/quota-warnings/states", s.protect(http.HandlerFunc(s.handleListQuotaWarningStates)))
	mux.Handle("POST /admin/quota-warnings/sweep", s.protect(s.requireSystem(http.HandlerFunc(s.handleRunQuotaWarningSweep))))
	mux.Handle("POST /admin/quota-warnings/reset/{email}", s.protect(s.requireSystem(http.HandlerFunc(s.handleResetQuotaWarningState))))

	mux.HandleFunc("POST /admin/ui/quota-warnings/policies", s.handleUISaveQuotaWarningPolicy)
	mux.HandleFunc("POST /admin/ui/quota-warnings/policies/{scope}/{id}/delete", s.handleUIDeleteQuotaWarningPolicy)
	mux.HandleFunc("POST /admin/ui/quota-warnings/sweep", s.handleUIRunQuotaWarningSweep)
	mux.HandleFunc("POST /admin/ui/quota-warnings/reset/{email}", s.handleUIResetQuotaWarningState)
}

func (s *Server) populateQuotaWarningViewData(data map[string]any) {
	if pols, err := s.dir.ListQuotaWarningPolicies("", 0); err == nil {
		data["QuotaPolicies"] = pols
	}
	if states, err := s.dir.ListQuotaWarningStates("", 0, 100); err == nil {
		data["QuotaStates"] = states
	}
	if stats, err := s.dir.GetQuotaWarningStats(); err == nil {
		data["QuotaStats"] = stats
	}
}

func (s *Server) handleListQuotaWarningPolicies(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	scopeType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope_type")))
	scopeID, err := parseOptionalInt64(r.URL.Query().Get("scope_id"))
	if err != nil || scopeID < 0 {
		http.Error(w, "invalid scope_id", http.StatusBadRequest)
		return
	}
	rows, err := s.dir.ListQuotaWarningPolicies(scopeType, scopeID)
	if err != nil {
		s.fail(w, "could not list quota warning policies", err, http.StatusInternalServerError)
		return
	}
	if sc.allRead {
		writeJSON(w, rows)
		return
	}
	filtered := make([]directory.QuotaWarningPolicy, 0, len(rows))
	for _, p := range rows {
		if quotaPolicyReadable(sc, p.ScopeType, p.ScopeID) {
			filtered = append(filtered, p)
		}
	}
	writeJSON(w, filtered)
}

func quotaPolicyReadable(sc ruleAccessScopes, scopeType string, scopeID int64) bool {
	if sc.allRead {
		return true
	}
	if scopeType == directory.BrandingScopeOrg {
		return slices.Contains(sc.orgReadIDs, scopeID)
	}
	if scopeType == directory.BrandingScopeDomain {
		return slices.Contains(sc.domReadIDs, scopeID)
	}
	return false
}

func (s *Server) handleUpsertQuotaWarningPolicy(w http.ResponseWriter, r *http.Request) {
	var in directory.QuotaWarningPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&in); err != nil {
		http.Error(w, "invalid policy payload", http.StatusBadRequest)
		return
	}
	in.ScopeType = strings.ToLower(strings.TrimSpace(in.ScopeType))
	if !s.canManageBrandingScope(claimsOf(r).UserID, in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	in.UpdatedBy = claimsOf(r).Login
	saved, err := s.dir.UpsertQuotaWarningPolicy(in)
	if err != nil {
		s.fail(w, "invalid quota warning policy", err, http.StatusBadRequest)
		return
	}
	s.auditAction(r, "quota_warning.policy.save", logging.Fields{"scope_type": saved.ScopeType, "scope_id": saved.ScopeID})
	writeJSON(w, saved)
}

func (s *Server) handleDeleteQuotaWarningPolicy(w http.ResponseWriter, r *http.Request) {
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidQuotaPolicyScope(scope, id) {
		http.Error(w, "invalid policy target", http.StatusBadRequest)
		return
	}
	if !s.canManageBrandingScope(claimsOf(r).UserID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteQuotaWarningPolicy(scope, id)
	if err != nil {
		s.fail(w, "could not delete policy", err, http.StatusBadRequest)
		return
	}
	if !deleted {
		http.Error(w, "policy not found", http.StatusNotFound)
		return
	}
	s.auditAction(r, "quota_warning.policy.delete", logging.Fields{"scope_type": scope, "scope_id": id})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListQuotaWarningStates(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	q := r.URL.Query()
	domFilter := strings.ToLower(strings.TrimSpace(q.Get("domain")))
	minThr, err := parseOptionalBoundedInt(q.Get("min_threshold"), 0, 0, 100)
	if err != nil {
		http.Error(w, "invalid min_threshold", http.StatusBadRequest)
		return
	}
	limit, err := parseOptionalBoundedInt(q.Get("limit"), 100, 1, 500)
	if err != nil {
		http.Error(w, "invalid limit", http.StatusBadRequest)
		return
	}
	rows, err := s.dir.ListQuotaWarningStates(domFilter, minThr, limit)
	if err != nil {
		s.fail(w, "could not list quota warning states", err, http.StatusInternalServerError)
		return
	}
	stats, err := s.dir.GetQuotaWarningStats()
	if err != nil {
		s.fail(w, "could not read quota warning stats", err, http.StatusInternalServerError)
		return
	}
	if !sc.allRead {
		rows = s.filterQuotaStatesByScope(rows, sc)
	}
	writeJSON(w, map[string]any{"states": rows, "stats": stats})
}

func (s *Server) filterQuotaStatesByScope(rows []directory.QuotaWarningState, sc ruleAccessScopes) []directory.QuotaWarningState {
	out := make([]directory.QuotaWarningState, 0, len(rows))
	for _, st := range rows {
		domID, orgID, found, err := s.dir.DomainScope(st.DomainName)
		if err != nil || !found {
			continue
		}
		if slices.Contains(sc.domReadIDs, domID) || (orgID > 0 && slices.Contains(sc.orgReadIDs, orgID)) {
			out = append(out, st)
		}
	}
	return out
}

func (s *Server) handleRunQuotaWarningSweep(w http.ResponseWriter, r *http.Request) {
	stats, err := s.runClusterQuotaWarningSweep(time.Now())
	if err != nil {
		s.fail(w, "quota warning sweep failed", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "quota_warning.sweep", logging.Fields{"checked": stats.Checked, "warned": stats.Warned, "cleared": stats.Cleared})
	writeJSON(w, stats)
}

func (s *Server) handleResetQuotaWarningState(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	if email == "" || !strings.Contains(email, "@") {
		http.Error(w, "invalid email", http.StatusBadRequest)
		return
	}
	if err := s.dir.ClearQuotaWarningState(email); err != nil {
		s.fail(w, "could not reset quota warning state", err, http.StatusInternalServerError)
		return
	}
	s.auditAction(r, "quota_warning.state.reset", logging.Fields{"email": email})
	writeJSON(w, map[string]any{"ok": true, "email": email})
}

func (s *Server) handleUISaveQuotaWarningPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	pol, errMsg := parseQuotaPolicyForm(r)
	if errMsg != "" {
		s.render(w, r, "user-status", map[string]any{"Error": errMsg})
		return
	}
	if !s.canManageBrandingScope(cl.UserID, pol.ScopeType, pol.ScopeID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	pol.UpdatedBy = cl.Login
	if _, err := s.dir.UpsertQuotaWarningPolicy(pol); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.policyInvalid", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/email-templates")
	w.WriteHeader(http.StatusOK)
}

func parseQuotaPolicyForm(r *http.Request) (directory.QuotaWarningPolicy, string) {
	scope := strings.ToLower(strings.TrimSpace(r.PostFormValue("scope_type")))
	scopeID, err := strconv.ParseInt(strings.TrimSpace(r.PostFormValue("scope_id")), 10, 64)
	if err != nil || !directory.IsValidQuotaPolicyScope(scope, scopeID) {
		return directory.QuotaWarningPolicy{}, "whitelabel.policyInvalid"
	}
	thr, tErr := directory.ParseQuotaWarnThresholds(r.PostFormValue("thresholds"))
	if tErr != nil || len(thr) == 0 {
		return directory.QuotaWarningPolicy{}, "whitelabel.policyInvalid"
	}
	cool, cErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("cooldown_hours")))
	if cErr != nil {
		cool = 24
	}
	admThr := 95
	if raw := strings.TrimSpace(r.PostFormValue("admin_threshold_pct")); raw != "" {
		n, aErr := strconv.Atoi(raw)
		if aErr != nil {
			return directory.QuotaWarningPolicy{}, "whitelabel.policyInvalid"
		}
		admThr = n
	}
	return directory.QuotaWarningPolicy{
		ScopeType: scope, ScopeID: scopeID, Enabled: r.PostFormValue("enabled") != "",
		Thresholds: thr, CooldownHours: cool, NotifyAdmin: r.PostFormValue("notify_admin") != "",
		AdminThresholdPct: admThr, AdminEmail: strings.TrimSpace(r.PostFormValue("admin_email")),
	}, ""
}

func (s *Server) handleUIDeleteQuotaWarningPolicy(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.PathValue("scope")))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !directory.IsValidQuotaPolicyScope(scope, id) {
		s.render(w, r, "user-status", map[string]any{"Error": "whitelabel.policyInvalid"})
		return
	}
	if !s.canManageBrandingScope(cl.UserID, scope, id) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if _, dErr := s.dir.DeleteQuotaWarningPolicy(scope, id); dErr != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.policyInvalid", dErr)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/email-templates")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUIRunQuotaWarningSweep(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	if _, err := s.runClusterQuotaWarningSweep(time.Now()); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.sweepFailed", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/email-templates")
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUIResetQuotaWarningState(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.PathValue("email")))
	if err := s.dir.ClearQuotaWarningState(email); err != nil {
		s.render(w, r, "user-status", map[string]any{"Error": s.notice("whitelabel.loadFailed", err)})
		return
	}
	w.Header().Set("HX-Redirect", "/admin/ui/email-templates")
	w.WriteHeader(http.StatusOK)
}

// runClusterQuotaWarningSweep evaluates every active mailbox using s.store (cluster-aware)
// and delivers threshold warnings through mta.DeliverDirect so remote pods receive warnings too.
func (s *Server) runClusterQuotaWarningSweep(now time.Time) (mta.QuotaWarningRunStats, error) {
	var stats mta.QuotaWarningRunStats
	users, err := s.dir.ListUsers()
	if err != nil {
		return stats, err
	}
	baseURL := ""
	if dCfg, found, dErr := s.dir.GetDigestSettings(); dErr == nil && found {
		baseURL = dCfg.BaseURL
	}
	for i := range users {
		u := users[i]
		if u.Status != directory.UserStatusActive {
			continue
		}
		maildir, hasMaildir := s.dir.Resolve(u.Username)
		if !hasMaildir || maildir == "" {
			continue
		}
		stats.Checked++
		uStats, sErr := s.sweepSingleClusterUser(u, maildir, baseURL, now)
		if sErr != nil {
			continue
		}
		stats.Warned += uStats.Warned
		stats.Cleared += uStats.Cleared
		stats.AdminNotified += uStats.AdminNotified
	}
	if qStats, gErr := s.dir.GetQuotaWarningStats(); gErr == nil {
		observability.SetQuotaWarningGauges(qStats.WarnedCount, qStats.CriticalCount)
	}
	return stats, nil
}

func (s *Server) sweepSingleClusterUser(u directory.UserInfo, maildir, baseURL string, now time.Time) (mta.QuotaWarningRunStats, error) {
	var out mta.QuotaWarningRunStats
	dom := directory.AddressDomain(u.Username)
	pol, err := s.dir.ResolveQuotaWarningPolicy(dom)
	if err != nil || !pol.Enabled {
		return out, err
	}
	limits, used, err := s.store.GetQuota(maildir)
	if err != nil {
		return out, err
	}
	limitBytes := objectstore.EffectiveQuotaBytes(limits)
	if limitBytes <= 0 {
		cleared, cErr := s.clearQuotaWarnIfPresent(u.Username, used, 0, now)
		out.Cleared = cleared
		return out, cErr
	}
	pct := int((used * 100) / limitBytes)
	crossed := highestQuotaTier(pct, pol.Thresholds)
	if crossed == 0 {
		cleared, cErr := s.clearQuotaWarnIfPresent(u.Username, used, limitBytes, now)
		out.Cleared = cleared
		return out, cErr
	}
	return s.deliverClusterQuotaTier(u.Username, dom, quotaKindName(limits), used, limitBytes, pct, crossed, baseURL, pol, now)
}

func (s *Server) deliverClusterQuotaTier(email, dom, kind string, used, limitBytes int64, pct, crossed int, baseURL string, pol directory.EffectiveQuotaWarningPolicy, now time.Time) (mta.QuotaWarningRunStats, error) {
	var out mta.QuotaWarningRunStats
	prev, hasPrev, err := s.dir.GetQuotaWarningState(email)
	if err != nil {
		return out, err
	}
	cool := time.Duration(max(pol.CooldownHours, 1)) * time.Hour
	if quotaTierInCooldown(hasPrev, crossed, prev, cool, now) {
		return out, nil
	}
	rendered, raw, send, err := s.buildClusterQuotaWarningMsg(email, dom, kind, used, limitBytes, pct, crossed, baseURL, now)
	if err != nil || !send {
		return out, err
	}
	from := "postmaster@" + dom
	if _, dErr := mta.DeliverDirect(s.dir, from, []string{email}, raw, now); dErr != nil {
		return out, dErr
	}
	out.Warned = 1
	observability.RecordQuotaWarningSent(crossed, "user")
	adminSent := s.maybeDeliverClusterAdminAlert(from, email, dom, rendered, pol, prev, pct, crossed, cool, now)
	if adminSent {
		out.AdminNotified = 1
		observability.RecordQuotaWarningSent(crossed, "admin")
	}
	if rErr := s.dir.RecordQuotaWarningTierSent(email, dom, used, limitBytes, pct, crossed, adminSent, now); rErr != nil {
		return out, rErr
	}
	return out, nil
}

func quotaTierInCooldown(hasPrev bool, crossed int, prev directory.QuotaWarningState, cool time.Duration, now time.Time) bool {
	return hasPrev && crossed <= prev.LastThresholdPct && now.Sub(time.Unix(prev.LastWarnedAt, 0)) < cool
}

func (s *Server) buildClusterQuotaWarningMsg(email, dom, kind string, used, limitBytes int64, pct, crossed int, baseURL string, now time.Time) (systpl.RenderedEmail, []byte, bool, error) {
	rendered, useTpl, err := systpl.RenderQuotaWarning(s.dir, email, email, baseURL, kind, used, limitBytes, pct, crossed, now)
	if err != nil || !useTpl {
		return systpl.RenderedEmail{}, nil, false, err
	}
	from := "postmaster@" + dom
	raw, err := systpl.BuildMultipartEmail(from, email, rendered.Subject, rendered.Text, rendered.HTML, "auto-generated", "", now)
	if err != nil {
		return systpl.RenderedEmail{}, nil, false, err
	}
	return rendered, raw, true, nil
}

func (s *Server) maybeDeliverClusterAdminAlert(from, userEmail, dom string, rendered systpl.RenderedEmail, pol directory.EffectiveQuotaWarningPolicy, prev directory.QuotaWarningState, pct, crossed int, cool time.Duration, now time.Time) bool {
	if !pol.NotifyAdmin || pct < pol.AdminThresholdPct {
		return false
	}
	if prev.LastAdminWarnedAt > 0 && crossed <= prev.LastAdminThresholdPct && now.Sub(time.Unix(prev.LastAdminWarnedAt, 0)) < cool {
		return false
	}
	target := strings.TrimSpace(pol.AdminEmail)
	if target == "" {
		target = "postmaster@" + dom
	}
	if strings.EqualFold(target, userEmail) {
		return false
	}
	subj := "[Admin Alert] " + rendered.Subject + " (" + userEmail + ")"
	raw, err := systpl.BuildMultipartEmail(from, target, subj, rendered.Text, rendered.HTML, "auto-generated", "", now)
	if err != nil {
		return false
	}
	if _, dErr := mta.DeliverDirect(s.dir, from, []string{target}, raw, now); dErr != nil {
		return false
	}
	return true
}

func (s *Server) clearQuotaWarnIfPresent(email string, used, limitBytes int64, now time.Time) (int, error) {
	prev, found, err := s.dir.GetQuotaWarningState(email)
	if err != nil || !found {
		return 0, err
	}
	if err := s.dir.ClearQuotaWarningState(email); err != nil {
		return 0, err
	}
	if em, ok := s.dir.(interface{ EmitWebhookEvent(directory.WebhookEvent) }); ok {
		em.EmitWebhookEvent(directory.WebhookEvent{
			EventType:  directory.WebhookEventMailboxQuotaCleared,
			DomainName: directory.AddressDomain(email),
			Actor:      "quotawarn",
			Data: map[string]any{
				"user_email":        email,
				"domain":            directory.AddressDomain(email),
				"previous_tier_pct": prev.LastThresholdPct,
				"used_bytes":        used,
				"limit_bytes":       limitBytes,
			},
			OccurredAt: now.Unix(),
		})
	}
	return 1, nil
}

func highestQuotaTier(pct int, thresholds []int) int {
	sorted := append([]int(nil), thresholds...)
	slices.Sort(sorted)
	hit := 0
	for _, t := range sorted {
		if pct >= t {
			hit = t
		}
	}
	return hit
}

func quotaKindName(q objectstore.QuotaLimits) string {
	if q.StorageKB > 0 {
		return "warning"
	}
	return "receive"
}
