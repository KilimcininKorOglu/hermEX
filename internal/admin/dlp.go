package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/logging"
)

type dlpRuleView struct {
	ID            int64
	Priority      int
	Name          string
	ScopeLabel    string
	Direction     string
	Action        string
	DetectorsDesc string
	Enabled       bool
	Editable      bool
}

type dlpIncidentView struct {
	ID         int64
	RuleName   string
	Direction  string
	Action     string
	Sender     string
	Recipients string
	Subject    string
	Preview    string
	TotalHits  int
	When       stamp
}

type adminDLPDomainResolver struct {
	dir Directory
}

func (r adminDLPDomainResolver) ResolveDomain(domain string) (int64, int64, bool, error) {
	return r.dir.DomainScope(domain)
}

func (s *Server) handleListDLPRules(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	rules, err := s.dir.ListDLPRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list dlp rules", err, http.StatusInternalServerError)
		return
	}
	if rules == nil {
		rules = []directory.DLPRule{}
	}
	writeJSON(w, rules)
}

func (s *Server) handleGetDLPRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "dlp rule id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	rule, found, err := s.dir.GetDLPRule(id)
	if err != nil {
		s.fail(w, "could not load dlp rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "dlp rule not found", http.StatusNotFound)
		return
	}
	if !sc.canReadScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your authority", http.StatusForbidden)
		return
	}
	writeJSON(w, rule)
}

func (s *Server) handleCreateDLPRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	var in directory.DLPRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateDLPRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeDLPRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your write authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateDLPRule(in)
	if err != nil {
		s.fail(w, "could not create dlp rule", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.create", logging.Fields{
		"rule_id": id, "name": in.Name, "scope_type": in.ScopeType, "scope_id": in.ScopeID,
	})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) handleUpdateDLPRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "dlp rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableDLPRule(w, cl.UserID, id)
	if !loaded {
		return
	}
	var in directory.DLPRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	if err := directory.ValidateDLPRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeDLPRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) || !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your write authority", http.StatusForbidden)
		return
	}
	updated, err := s.dir.UpdateDLPRule(in)
	if err != nil {
		s.fail(w, "could not update dlp rule", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "dlp rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.update", logging.Fields{
		"rule_id": id, "name": in.Name, "enabled": in.Enabled,
	})
	writeJSON(w, in)
}

func (s *Server) handleDeleteDLPRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "dlp rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableDLPRule(w, cl.UserID, id)
	if !loaded {
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your write authority", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteDLPRule(id)
	if err != nil {
		s.fail(w, "could not delete dlp rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "dlp rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.delete", logging.Fields{"rule_id": id, "name": existing.Name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) loadEditableDLPRule(w http.ResponseWriter, userID, id int64) (ruleAccessScopes, directory.DLPRule, bool) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.DLPRule{}, false
	}
	existing, found, err := s.dir.GetDLPRule(id)
	if err != nil {
		s.fail(w, "could not load dlp rule", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.DLPRule{}, false
	}
	if !found {
		http.Error(w, "dlp rule not found", http.StatusNotFound)
		return ruleAccessScopes{}, directory.DLPRule{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your write authority", http.StatusForbidden)
		return ruleAccessScopes{}, directory.DLPRule{}, false
	}
	return sc, existing, true
}

func (s *Server) handleTestDLPRules(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	var in struct {
		Sender     string   `json:"sender"`
		Recipients []string `json:"recipients"`
		Subject    string   `json:"subject"`
		Body       string   `json:"body"`
		Raw        string   `json:"raw"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	raw := []byte(in.Raw)
	if len(raw) == 0 {
		raw = []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
			strings.TrimSpace(in.Sender), strings.Join(in.Recipients, ", "), strings.TrimSpace(in.Subject), in.Body))
	}
	rules, err := s.dir.ListDLPRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not load dlp rules", err, http.StatusInternalServerError)
		return
	}
	res, err := dlp.Evaluate(filterEnabledDLPRules(rules), dlp.EvalInput{
		Sender:     in.Sender,
		Recipients: in.Recipients,
		Raw:        raw,
		Resolver:   adminDLPDomainResolver{dir: s.dir},
	})
	if err != nil {
		s.fail(w, "could not evaluate dlp rules", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func filterEnabledDLPRules(rules []directory.DLPRule) []directory.DLPRule {
	out := make([]directory.DLPRule, 0, len(rules))
	for i := range rules {
		if rules[i].Enabled {
			out = append(out, rules[i])
		}
	}
	return out
}

func (s *Server) handleListDLPIncidents(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	limit := parseDLPLimit(r.URL.Query().Get("limit"))
	items, err := s.dir.ListDLPIncidents(action, sc.allRead, sc.orgReadIDs, sc.domReadIDs, limit)
	if err != nil {
		s.fail(w, "could not list dlp incidents", err, http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []directory.DLPIncident{}
	}
	writeJSON(w, items)
}

func parseDLPLimit(raw string) int {
	if raw == "" {
		return 100
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 100
	}
	return min(n, 500)
}

func (s *Server) handleGetDLPIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "dlp incident id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve dlp scopes", err, http.StatusInternalServerError)
		return
	}
	inc, found, err := s.dir.GetDLPIncident(id)
	if err != nil {
		s.fail(w, "could not load dlp incident", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "dlp incident not found", http.StatusNotFound)
		return
	}
	if !sc.canReadIncident(inc) {
		http.Error(w, "forbidden: dlp incident outside your authority", http.StatusForbidden)
		return
	}
	writeJSON(w, inc)
}

func (a ruleAccessScopes) canReadIncident(inc directory.DLPIncident) bool {
	if a.allRead {
		return true
	}
	for i := range a.orgReadIDs {
		if a.orgReadIDs[i] == inc.OrgID && inc.OrgID > 0 {
			return true
		}
	}
	for i := range a.domReadIDs {
		if a.domReadIDs[i] == inc.DomainID && inc.DomainID > 0 {
			return true
		}
	}
	return false
}

func (s *Server) handlePurgeDLPIncidents(w http.ResponseWriter, r *http.Request) {
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 3650 {
			http.Error(w, "days must be between 1 and 3650", http.StatusBadRequest)
			return
		}
		days = parsed
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	removed, err := s.dir.PurgeDLPIncidents(cutoff)
	if err != nil {
		s.fail(w, "could not purge dlp incidents", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "dlp_incident.purge", logging.Fields{"days": days, "deleted": removed})
	writeJSON(w, map[string]any{"deleted": removed, "days": days})
}

func (s *Server) handleUIDLP(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "dlp.html", s.dlpPageData(r, cl.UserID, sc, panelNotice{}))
}

func (s *Server) handleUICreateDLPRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	scopeType, scopeID, parsed := parseScopeValue(r.FormValue("scope"))
	if !parsed {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, errorNotice("dlp.invalidScope")))
		return
	}
	rule := buildUIDLPRule(r, scopeType, scopeID)
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateDLPRule(rule)
	if err != nil {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, s.failNotice("dlp.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.create", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, okNotice("dlp.saved")))
}

func buildUIDLPRule(r *http.Request, scopeType string, scopeID int64) directory.DLPRule {
	prio := 100
	if p, err := strconv.Atoi(strings.TrimSpace(r.FormValue("priority"))); err == nil && p != 0 {
		prio = p
	}
	minHits := 1
	if m, err := strconv.Atoi(strings.TrimSpace(r.FormValue("min_matches"))); err == nil && m > 0 {
		minHits = m
	}
	return directory.NormalizeDLPRule(directory.DLPRule{
		Name:           r.FormValue("name"),
		ScopeType:      scopeType,
		ScopeID:        scopeID,
		Priority:       prio,
		Enabled:        true,
		Direction:      r.FormValue("direction"),
		StopProcessing: r.FormValue("stop_processing") == "on",
		Detectors: directory.DLPDetectors{
			Builtin:         r.Form["builtin"],
			Keywords:        splitCommaList(r.FormValue("keywords")),
			Regexes:         splitNonEmptyLines(r.FormValue("regexes")),
			MinMatches:      minHits,
			ScanAttachments: r.FormValue("scan_attachments") == "on",
		},
		Action:        r.FormValue("action"),
		RejectReason:  r.FormValue("reject_reason"),
		PolicyTip:     r.FormValue("policy_tip"),
		AllowOverride: r.FormValue("allow_override") == "on",
		NotifyAdmins:  r.FormValue("notify_admins") == "on",
		NotifyEmails:  splitCommaList(r.FormValue("notify_emails")),
		Moderators:    splitCommaList(r.FormValue("moderators")),
	})
}

func splitNonEmptyLines(raw string) []string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []string
	for i := range lines {
		v := strings.TrimSpace(lines[i])
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleUIToggleDLPRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "dlp rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetDLPRule(id)
	if err != nil || !found {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, errorNotice("dlp.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your authority", http.StatusForbidden)
		return
	}
	rule.Enabled = !rule.Enabled
	if updated, uErr := s.dir.UpdateDLPRule(rule); uErr != nil || !updated {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, s.failNotice("dlp.saveFailed", uErr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.toggle", logging.Fields{"rule_id": id, "enabled": rule.Enabled})
	s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, okNotice("dlp.saved")))
}

func (s *Server) handleUIDeleteDLPRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "dlp rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetDLPRule(id)
	if err != nil || !found {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, errorNotice("dlp.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: dlp rule scope outside your authority", http.StatusForbidden)
		return
	}
	if deleted, dErr := s.dir.DeleteDLPRule(id); dErr != nil || !deleted {
		s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, s.failNotice("dlp.deleteFailed", dErr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "dlp_rule.delete", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "dlp-panel", s.dlpPageData(r, cl.UserID, sc, okNotice("dlp.removed")))
}

func (s *Server) dlpPageData(r *http.Request, userID int64, sc ruleAccessScopes, notice panelNotice) map[string]any {
	data := map[string]any{"Nav": "dlp", "CSRF": csrfCookieValue(r), "Notice": notice}
	rules, err := s.dir.ListDLPRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		data["Error"] = s.notice("dlp.unread", err)
	}
	actionFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action")))
	incidents, iErr := s.dir.ListDLPIncidents(actionFilter, sc.allRead, sc.orgReadIDs, sc.domReadIDs, 100)
	if iErr != nil && data["Error"] == nil {
		data["Error"] = s.notice("dlp.incidentsUnread", iErr)
	}
	orgNames, domNames := s.scopeNameMaps()
	opts := s.writableScopeOptions(sc, orgNames, domNames)
	data["Rules"] = buildDLPRuleViews(rules, sc, orgNames, domNames)
	data["Incidents"] = buildDLPIncidentViews(incidents, requestClock(r).unix)
	data["ActionFilter"] = actionFilter
	data["ScopeOptions"] = opts
	data["CanCreate"] = userID != 0 && len(opts) > 0
	return data
}

func buildDLPRuleViews(rules []directory.DLPRule, sc ruleAccessScopes, orgNames, domNames map[int64]string) []dlpRuleView {
	views := make([]dlpRuleView, 0, len(rules))
	for i := range rules {
		r := rules[i]
		views = append(views, dlpRuleView{
			ID:            r.ID,
			Priority:      r.Priority,
			Name:          r.Name,
			ScopeLabel:    formatScopeLabel(r.ScopeType, r.ScopeID, orgNames, domNames),
			Direction:     r.Direction,
			Action:        r.Action,
			DetectorsDesc: summarizeDLPDetectors(r.Detectors),
			Enabled:       r.Enabled,
			Editable:      sc.canWriteScope(r.ScopeType, r.ScopeID),
		})
	}
	return views
}

func summarizeDLPDetectors(d directory.DLPDetectors) string {
	var parts []string
	if len(d.Builtin) > 0 {
		parts = append(parts, strings.Join(d.Builtin, ","))
	}
	if len(d.Keywords) > 0 {
		parts = append(parts, fmt.Sprintf("%d keywords", len(d.Keywords)))
	}
	if len(d.Regexes) > 0 {
		parts = append(parts, fmt.Sprintf("%d regexes", len(d.Regexes)))
	}
	if d.ScanAttachments {
		parts = append(parts, "+att")
	}
	return strings.Join(parts, " | ")
}

func buildDLPIncidentViews(items []directory.DLPIncident, clk func(int64) stamp) []dlpIncidentView {
	views := make([]dlpIncidentView, 0, len(items))
	for i := range items {
		inc := items[i]
		views = append(views, dlpIncidentView{
			ID:         inc.ID,
			RuleName:   inc.RuleName,
			Direction:  inc.Direction,
			Action:     inc.Action,
			Sender:     inc.Sender,
			Recipients: strings.Join(inc.Recipients, ", "),
			Subject:    inc.Subject,
			Preview:    formatMaskedIncidentMatches(inc.Matches),
			TotalHits:  inc.TotalMatches,
			When:       clk(inc.CreatedAt),
		})
	}
	return views
}

func formatMaskedIncidentMatches(matches []directory.DLPIncidentMatch) string {
	parts := make([]string, 0, len(matches))
	for i := range matches {
		m := matches[i]
		parts = append(parts, fmt.Sprintf("%s: %s (x%d)", m.Type, m.MaskedPreview, m.Count))
	}
	return strings.Join(parts, "; ")
}
