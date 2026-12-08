package admin

import (
	"net/http"
	"net/url"
	"strings"

	"hermex/internal/directory"
)

const defaultAuditRetentionDisplay = directory.DefaultAuditRetentionDays

type auditEventView struct {
	ID            int64
	Time          stamp
	Source        string
	Category      string
	Action        string
	Outcome       string
	Actor         string
	ActorType     string
	AuthMethod    string
	AuthTokenID   int64
	AuthTokenName string
	SessionID     string
	CorrelationID string
	RemoteIP      string
	TargetType    string
	Target        string
	OrgID         int64
	DomainID      int64
	DetailsJSON   string
	PrevHash      string
	EventHash     string
}

func (s *Server) uiRequireAuditRead(w http.ResponseWriter, r *http.Request) (claims, ruleAccessScopes, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerAuditScopes(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires audit read authority", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) handleUIAudit(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiRequireAuditRead(w, r)
	if !ok {
		return
	}
	data := s.auditPageData(r, cl, sc, panelNotice{})
	s.render(w, r, "audit.html", data)
}

func (s *Server) auditPageData(r *http.Request, cl claims, sc ruleAccessScopes, notice panelNotice) map[string]any {
	f, sc2, allowed, err := s.auditFilterForUI(r, cl.UserID)
	if !allowed {
		sc2 = sc
	}
	q := r.URL.Query()
	data := map[string]any{
		"Nav": "audit", "CSRF": csrfCookieValue(r), "Clock": requestClock(r),
		"AllScopes": sc2.allRead, "IsSystemAdmin": s.isSystemAdmin(cl.UserID),
		"IsSystemRead": s.isSystemReadAdmin(cl.UserID), "CanVerifyAudit": s.canVerifyAudit(cl.UserID), "Notice": notice,
		"Filter": map[string]string{
			"source":         q.Get("source"),
			"category":       q.Get("category"),
			"outcome":        q.Get("outcome"),
			"actor":          q.Get("actor"),
			"target":         q.Get("target"),
			"token_id":       q.Get("token_id"),
			"session_id":     q.Get("session_id"),
			"correlation_id": q.Get("correlation_id"),
			"ip":             firstNonEmptyStr(q.Get("ip"), q.Get("remote_ip")),
			"from":           firstNonEmptyStr(q.Get("from"), q.Get("since")),
			"to":             firstNonEmptyStr(q.Get("to"), q.Get("until")),
			"q":              q.Get("q"),
		},
		"ExportQuery": buildAuditExportQuery(q),
	}
	s.fillAuditEventsList(r, data, f, err)
	return data
}

func (s *Server) fillAuditEventsList(r *http.Request, data map[string]any, f directory.AuditFilter, scopeErr error) {
	if scopeErr != nil {
		data["Error"] = s.notice("auditTrail.queryFailed", scopeErr)
		return
	}
	items, total, err := s.dir.ListAuditEvents(f)
	if err != nil {
		data["Error"] = s.notice("auditTrail.queryFailed", err)
		return
	}
	c := requestClock(r)
	views := make([]auditEventView, 0, len(items))
	for idx := range items {
		views = append(views, toAuditEventView(c, items[idx]))
	}
	data["Events"] = views
	data["Total"] = total
	data["Offset"] = f.Offset
	data["Limit"] = f.Limit
	data["HasPrev"] = f.Offset > 0
	data["PrevOffset"] = max(f.Offset-f.Limit, 0)
	data["HasNext"] = f.Offset+len(views) < total
	data["NextOffset"] = f.Offset + f.Limit
	data["PageQuery"] = buildAuditPageQuery(r.URL.Query())
}

func toAuditEventView(c clock, ev directory.AuditEvent) auditEventView {
	return auditEventView{
		ID: ev.ID, Time: c.unix(ev.OccurredAt), Source: ev.Source, Category: ev.Category,
		Action: ev.Action, Outcome: ev.Outcome, Actor: ev.Actor, ActorType: ev.ActorType,
		AuthMethod: ev.AuthMethod, AuthTokenID: ev.AuthTokenID, AuthTokenName: ev.AuthTokenName,
		SessionID: ev.SessionID, CorrelationID: ev.CorrelationID, RemoteIP: ev.RemoteIP,
		TargetType: ev.TargetType, Target: ev.Target, OrgID: ev.OrgID, DomainID: ev.DomainID,
		DetailsJSON: ev.DetailsJSON, PrevHash: ev.PrevHash, EventHash: ev.EventHash,
	}
}

func buildAuditExportQuery(q url.Values) string {
	vals := url.Values{}
	keys := []string{"source", "category", "action", "outcome", "actor", "target", "token_id", "session_id", "correlation_id", "ip", "from", "to", "q"}
	for idx := range keys {
		if v := strings.TrimSpace(q.Get(keys[idx])); v != "" {
			vals.Set(keys[idx], v)
		}
	}
	enc := vals.Encode()
	if enc == "" {
		return ""
	}
	return "&" + enc
}

func buildAuditPageQuery(q url.Values) string {
	vals := url.Values{}
	keys := []string{"source", "category", "action", "outcome", "actor", "target", "token_id", "session_id", "correlation_id", "ip", "from", "to", "q", "limit"}
	for idx := range keys {
		if v := strings.TrimSpace(q.Get(keys[idx])); v != "" {
			vals.Set(keys[idx], v)
		}
	}
	enc := vals.Encode()
	if enc == "" {
		return ""
	}
	return "&" + enc
}

func (s *Server) handleUIVerifyAudit(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validFormOrHeaderCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	if !s.canVerifyAudit(cl.UserID) {
		http.Error(w, "forbidden: requires audit verify authority", http.StatusForbidden)
		return
	}
	res, err := s.dir.VerifyAuditChain()
	if err != nil {
		s.render(w, r, "audit-verify-panel", map[string]any{
			"CSRF": csrfCookieValue(r), "VerifyError": s.notice("auditTrail.verifyFailed", err),
		})
		return
	}
	s.render(w, r, "audit-verify-panel", map[string]any{
		"CSRF": csrfCookieValue(r), "VerifyResult": res, "HasResult": true,
	})
}

func validFormOrHeaderCSRF(r *http.Request) bool {
	return validCSRF(r) || validFormCSRF(r)
}

func (s *Server) fillAuditRetention(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetAuditSettings()
	if !s.noteRead(failed, "audit-retention", "what.auditRetention", err) {
		return
	}
	days := defaultAuditRetentionDisplay
	if found {
		days = st.RetentionDays
	}
	data["AuditRetentionDays"] = days
}

func (s *Server) auditRetentionPanelData(r *http.Request, notice panelNotice) map[string]any {
	failed := readFailures{}
	data := map[string]any{"Notice": notice, "CSRF": csrfCookieValue(r), "ReadFailed": failed}
	s.fillAuditRetention(data, failed)
	return data
}

func (s *Server) handleUISaveAuditRetention(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	raw := strings.TrimSpace(r.PostFormValue("audit_retention_days"))
	days := defaultAuditRetentionDisplay
	if raw != "" {
		days = formInt(r, "audit_retention_days")
	}
	if days < 0 {
		s.render(w, r, "audit-retention-panel", s.auditRetentionPanelData(r, errorNotice("settings.retentionInvalid")))
		return
	}
	oldSt, oldFound, oldErr := s.dir.GetAuditSettings()
	if err := s.dir.SetAuditRetentionDays(days); err != nil {
		s.render(w, r, "audit-retention-panel", s.auditRetentionPanelData(r, s.failNotice("settings.retentionFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "audit.retention", map[string]any{
		"old_days":       auditOld(oldSt.RetentionDays, oldErr),
		"old_configured": oldFound,
		"new_days":       days,
	})
	done := "settings.auditSaved"
	if days == 0 {
		done = "settings.auditForever"
	}
	s.render(w, r, "audit-retention-panel", s.auditRetentionPanelData(r, okNotice(done)))
}
