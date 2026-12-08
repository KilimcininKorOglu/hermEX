package admin

import (
	"encoding/json"
	"net/http"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type journalRuleView struct {
	ID              int64
	Name            string
	ScopeLabel      string
	Enabled         bool
	JournalEmail    string
	RecipientFilter string
	JournalScope    string
	Editable        bool
}

func (s *Server) handleListJournalRules(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve journal scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	rules, err := s.dir.ListJournalRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list journal rules", err, http.StatusInternalServerError)
		return
	}
	if rules == nil {
		rules = []directory.JournalRule{}
	}
	writeJSON(w, rules)
}

func (s *Server) handleGetJournalRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "journal rule id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve journal scopes", err, http.StatusInternalServerError)
		return
	}
	rule, found, err := s.dir.GetJournalRule(id)
	if err != nil {
		s.fail(w, "could not load journal rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "journal rule not found", http.StatusNotFound)
		return
	}
	if !sc.canReadScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	writeJSON(w, rule)
}

func (s *Server) handleCreateJournalRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve journal scopes", err, http.StatusInternalServerError)
		return
	}
	var in directory.JournalRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateJournalRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeJournalRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateJournalRule(in)
	if err != nil {
		s.fail(w, "could not create journal rule", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.create", logging.Fields{
		"rule_id": id, "name": in.Name, "scope_type": in.ScopeType, "scope_id": in.ScopeID,
	})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) handleUpdateJournalRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "journal rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableJournalRule(w, cl.UserID, id)
	if !loaded {
		return
	}
	var in directory.JournalRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	if err := directory.ValidateJournalRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeJournalRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) || !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	updated, err := s.dir.UpdateJournalRule(in)
	if err != nil {
		s.fail(w, "could not update journal rule", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "journal rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.update", logging.Fields{
		"rule_id": id, "name": in.Name, "enabled": in.Enabled,
	})
	writeJSON(w, in)
}

func (s *Server) handleDeleteJournalRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "journal rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableJournalRule(w, cl.UserID, id)
	if !loaded {
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteJournalRule(id)
	if err != nil {
		s.fail(w, "could not delete journal rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "journal rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.delete", logging.Fields{"rule_id": id, "name": existing.Name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) loadEditableJournalRule(w http.ResponseWriter, userID, id int64) (ruleAccessScopes, directory.JournalRule, bool) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		s.fail(w, "could not resolve journal scopes", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.JournalRule{}, false
	}
	existing, found, err := s.dir.GetJournalRule(id)
	if err != nil {
		s.fail(w, "could not load journal rule", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.JournalRule{}, false
	}
	if !found {
		http.Error(w, "journal rule not found", http.StatusNotFound)
		return ruleAccessScopes{}, directory.JournalRule{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return ruleAccessScopes{}, directory.JournalRule{}, false
	}
	return sc, existing, true
}

func (s *Server) handleUIJournaling(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "journaling.html", s.journalingPageData(r, cl.UserID, sc, panelNotice{}))
}

func (s *Server) handleUICreateJournalRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	scopeType, scopeID, parsed := parseScopeValue(r.FormValue("scope"))
	if !parsed {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, errorNotice("journaling.invalidScope")))
		return
	}
	rule := directory.NormalizeJournalRule(directory.JournalRule{
		Name:            r.FormValue("name"),
		ScopeType:       scopeType,
		ScopeID:         scopeID,
		Enabled:         true,
		JournalEmail:    r.FormValue("journal_email"),
		RecipientFilter: r.FormValue("recipient_filter"),
		JournalScope:    r.FormValue("journal_scope"),
	})
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateJournalRule(rule)
	if err != nil {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, s.failNotice("journaling.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.create", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, okNotice("journaling.saved")))
}

func (s *Server) handleUIToggleJournalRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "journal rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetJournalRule(id)
	if err != nil || !found {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, errorNotice("journaling.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	rule.Enabled = !rule.Enabled
	if updated, uErr := s.dir.UpdateJournalRule(rule); uErr != nil || !updated {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, s.failNotice("journaling.saveFailed", uErr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.toggle", logging.Fields{"rule_id": id, "enabled": rule.Enabled})
	s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, okNotice("journaling.saved")))
}

func (s *Server) handleUIDeleteJournalRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "journal rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetJournalRule(id)
	if err != nil || !found {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, errorNotice("journaling.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	if deleted, dErr := s.dir.DeleteJournalRule(id); dErr != nil || !deleted {
		s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, s.failNotice("journaling.deleteFailed", dErr)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "journal_rule.delete", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "journaling-panel", s.journalingPageData(r, cl.UserID, sc, okNotice("journaling.removed")))
}

func (s *Server) journalingPageData(r *http.Request, userID int64, sc ruleAccessScopes, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav": "journaling", "CSRF": csrfCookieValue(r), "Notice": notice,
	}
	rules, err := s.dir.ListJournalRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		data["Error"] = s.notice("journaling.unread", err)
	}
	orgNames, domNames := s.scopeNameMaps()
	views := make([]journalRuleView, 0, len(rules))
	for i := range rules {
		rule := rules[i]
		views = append(views, journalRuleView{
			ID:              rule.ID,
			Name:            rule.Name,
			ScopeLabel:      formatScopeLabel(rule.ScopeType, rule.ScopeID, orgNames, domNames),
			Enabled:         rule.Enabled,
			JournalEmail:    rule.JournalEmail,
			RecipientFilter: rule.RecipientFilter,
			JournalScope:    rule.JournalScope,
			Editable:        sc.canWriteScope(rule.ScopeType, rule.ScopeID),
		})
	}
	opts := s.writableScopeOptions(sc, orgNames, domNames)
	data["Rules"] = views
	data["ScopeOptions"] = opts
	data["CanCreate"] = userID != 0 && len(opts) > 0
	return data
}
