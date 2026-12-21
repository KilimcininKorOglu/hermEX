package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type transportRuleView struct {
	ID             int64
	Name           string
	ScopeLabel     string
	Priority       int
	Enabled        bool
	Direction      string
	StopProcessing bool
	Summary        string
	Editable       bool
}

type scopeOptionView struct {
	Value string
	Label string
}

func (s *Server) handleListTransportRules(w http.ResponseWriter, r *http.Request) {
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve rule scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	rules, err := s.dir.ListTransportRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list transport rules", err, http.StatusInternalServerError)
		return
	}
	if rules == nil {
		rules = []directory.TransportRule{}
	}
	writeJSON(w, rules)
}

func (s *Server) handleGetTransportRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "rule id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve rule scopes", err, http.StatusInternalServerError)
		return
	}
	rule, found, err := s.dir.GetTransportRule(id)
	if err != nil {
		s.fail(w, "could not load transport rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "transport rule not found", http.StatusNotFound)
		return
	}
	if !sc.canReadRule(rule) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	writeJSON(w, rule)
}

func (s *Server) handleCreateTransportRule(w http.ResponseWriter, r *http.Request) {
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve rule scopes", err, http.StatusInternalServerError)
		return
	}
	var in directory.TransportRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in = directory.NormalizeTransportRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	if err := directory.ValidateTransportRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := s.dir.CreateTransportRule(in)
	if err != nil {
		s.fail(w, "could not create transport rule", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.create", logging.Fields{
		"rule_id": id, "name": in.Name, "scope_type": in.ScopeType, "scope_id": in.ScopeID,
	})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) handleUpdateTransportRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableRule(w, cl.UserID, id)
	if !loaded {
		return
	}
	in, decoded := decodeValidatedRuleUpdate(w, r, id, sc)
	if !decoded {
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	updated, err := s.dir.UpdateTransportRule(in)
	if err != nil {
		s.fail(w, "could not update transport rule", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "transport rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.update", logging.Fields{
		"rule_id": id, "name": in.Name, "enabled": in.Enabled,
	})
	writeJSON(w, in)
}

func (s *Server) loadEditableRule(w http.ResponseWriter, userID, id int64) (ruleAccessScopes, directory.TransportRule, bool) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		s.fail(w, "could not resolve rule scopes", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.TransportRule{}, false
	}
	existing, found, err := s.dir.GetTransportRule(id)
	if err != nil {
		s.fail(w, "could not load transport rule", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.TransportRule{}, false
	}
	if !found {
		http.Error(w, "transport rule not found", http.StatusNotFound)
		return ruleAccessScopes{}, directory.TransportRule{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return ruleAccessScopes{}, directory.TransportRule{}, false
	}
	return sc, existing, true
}

func decodeValidatedRuleUpdate(w http.ResponseWriter, r *http.Request, id int64, sc ruleAccessScopes) (directory.TransportRule, bool) {
	var in directory.TransportRule
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return directory.TransportRule{}, false
	}
	in.ID = id
	in = directory.NormalizeTransportRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden: target rule scope outside your write authority", http.StatusForbidden)
		return directory.TransportRule{}, false
	}
	if err := directory.ValidateTransportRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return directory.TransportRule{}, false
	}
	return in, true
}

func (s *Server) handleDeleteTransportRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve rule scopes", err, http.StatusInternalServerError)
		return
	}
	existing, found, err := s.dir.GetTransportRule(id)
	if err != nil {
		s.fail(w, "could not load transport rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "transport rule not found", http.StatusNotFound)
		return
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your write authority", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteTransportRule(id)
	if err != nil {
		s.fail(w, "could not delete transport rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "transport rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.delete", logging.Fields{"rule_id": id, "name": existing.Name})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUITransportRules(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRulePage(w, r, false)
	if !ok {
		return
	}
	s.render(w, r, "transport_rules.html", s.transportRulesPageData(r, cl.UserID, sc, panelNotice{}))
}

func (s *Server) handleUICreateTransportRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	rule, parseErr := s.parseUITransportRuleForm(r)
	if parseErr != "" {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, errorNotice(parseErr)))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	id, err := s.dir.CreateTransportRule(rule)
	if err != nil {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, s.failNotice("transportRules.saveFailed", err)))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.create", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, okNotice("transportRules.saved")))
}

func (s *Server) handleUIToggleTransportRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetTransportRule(id)
	if err != nil || !found {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, errorNotice("transportRules.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	rule.Enabled = !rule.Enabled
	updated, err := s.dir.UpdateTransportRule(rule)
	if err != nil {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, s.failNotice("transportRules.saveFailed", err)))
		return
	}
	if !updated {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, errorNotice("transportRules.notFound")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.toggle", logging.Fields{"rule_id": id, "enabled": rule.Enabled})
	s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, okNotice("transportRules.saved")))
}

func (s *Server) handleUIDeleteTransportRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	id, idOK := parsePathInt64(w, r, "id", "rule id")
	if !idOK {
		return
	}
	rule, found, err := s.dir.GetTransportRule(id)
	if err != nil || !found {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, errorNotice("transportRules.notFound")))
		return
	}
	if !sc.canWriteScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: rule scope outside your authority", http.StatusForbidden)
		return
	}
	deleted, err := s.dir.DeleteTransportRule(id)
	if err != nil {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, s.failNotice("transportRules.deleteFailed", err)))
		return
	}
	if !deleted {
		s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, errorNotice("transportRules.notFound")))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "transport_rule.delete", logging.Fields{"rule_id": id, "name": rule.Name})
	s.render(w, r, "transport-rules-panel", s.transportRulesPageData(r, cl.UserID, sc, okNotice("transportRules.removed")))
}

func (s *Server) uiScopedRulePage(w http.ResponseWriter, r *http.Request) (claims, ruleAccessScopes, bool) {
	cl, authed := s.uiClaims(r)
	if !authed {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, ruleAccessScopes{}, false
	}
	sc, err := s.callerRuleScopes(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, ruleAccessScopes{}, false
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires a domain, organization, or system administrator", http.StatusForbidden)
		return claims{}, ruleAccessScopes{}, false
	}
	return cl, sc, true
}

func (s *Server) transportRulesPageData(r *http.Request, userID int64, sc ruleAccessScopes, notice panelNotice) map[string]any {
	data := map[string]any{
		"Nav": "transportrules", "CSRF": csrfCookieValue(r), "Notice": notice,
	}
	rules, err := s.dir.ListTransportRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		data["Error"] = s.notice("transportRules.unread", err)
	}
	orgNames, domNames := s.scopeNameMaps()
	views := make([]transportRuleView, 0, len(rules))
	for i := range rules {
		rule := rules[i]
		views = append(views, transportRuleView{
			ID:             rule.ID,
			Name:           rule.Name,
			ScopeLabel:     formatScopeLabel(rule.ScopeType, rule.ScopeID, orgNames, domNames),
			Priority:       rule.Priority,
			Enabled:        rule.Enabled,
			Direction:      rule.Direction,
			StopProcessing: rule.StopProcessing,
			Summary:        summarizeRuleActions(rule),
			Editable:       sc.canWriteScope(rule.ScopeType, rule.ScopeID),
		})
	}
	data["Rules"] = views
	data["ScopeOptions"] = s.writableScopeOptions(sc, orgNames, domNames)
	data["CanCreate"] = len(data["ScopeOptions"].([]scopeOptionView)) > 0
	if userID == 0 {
		data["CanCreate"] = false
	}
	return data
}

func (s *Server) scopeNameMaps() (orgs, doms map[int64]string) {
	orgs = map[int64]string{}
	doms = map[int64]string{}
	if oList, err := s.dir.ListOrgs(); err == nil {
		for i := range oList {
			orgs[oList[i].ID] = oList[i].Name
		}
	}
	if dList, err := s.dir.ListDomains(); err == nil {
		for i := range dList {
			doms[dList[i].ID] = dList[i].Name
		}
	}
	return orgs, doms
}

func (s *Server) writableScopeOptions(sc ruleAccessScopes, orgNames, domNames map[int64]string) []scopeOptionView {
	var opts []scopeOptionView
	if sc.allWrite {
		opts = append(opts, scopeOptionView{Value: "global:0", Label: "global"})
		for id, name := range orgNames {
			opts = append(opts, scopeOptionView{Value: "org:" + strconv.FormatInt(id, 10), Label: "org: " + name})
		}
		for id, name := range domNames {
			opts = append(opts, scopeOptionView{Value: "domain:" + strconv.FormatInt(id, 10), Label: "domain: " + name})
		}
		return opts
	}
	for i := range sc.orgWriteIDs {
		id := sc.orgWriteIDs[i]
		name := orgNames[id]
		if name == "" {
			name = strconv.FormatInt(id, 10)
		}
		opts = append(opts, scopeOptionView{Value: "org:" + strconv.FormatInt(id, 10), Label: "org: " + name})
	}
	for i := range sc.domWriteIDs {
		id := sc.domWriteIDs[i]
		name := domNames[id]
		if name == "" {
			name = strconv.FormatInt(id, 10)
		}
		opts = append(opts, scopeOptionView{Value: "domain:" + strconv.FormatInt(id, 10), Label: "domain: " + name})
	}
	return opts
}

func formatScopeLabel(scopeType string, scopeID int64, orgNames, domNames map[int64]string) string {
	switch scopeType {
	case directory.RuleScopeGlobal:
		return "global"
	case directory.RuleScopeOrg:
		if n := orgNames[scopeID]; n != "" {
			return "org: " + n
		}
		return "org #" + strconv.FormatInt(scopeID, 10)
	case directory.RuleScopeDomain:
		if n := domNames[scopeID]; n != "" {
			return "domain: " + n
		}
		return "domain #" + strconv.FormatInt(scopeID, 10)
	}
	return scopeType
}

func summarizeRuleActions(r directory.TransportRule) string {
	var parts []string
	if r.Actions.Block {
		parts = append(parts, "block")
	}
	if r.Actions.Drop {
		parts = append(parts, "drop")
	}
	if r.Actions.Moderate {
		parts = append(parts, "moderate")
	}
	if len(r.Actions.RedirectTo) > 0 {
		parts = append(parts, "redirect:"+strings.Join(r.Actions.RedirectTo, ","))
	}
	if len(r.Actions.BccTo) > 0 {
		parts = append(parts, "bcc:"+strings.Join(r.Actions.BccTo, ","))
	}
	if len(r.Actions.AddHeaders) > 0 {
		parts = append(parts, "add_header:"+strconv.Itoa(len(r.Actions.AddHeaders)))
	}
	if d := r.Actions.Disclaimer; d != nil {
		parts = append(parts, "disclaimer:"+d.Location+"("+d.FallbackAction+")")
	}
	if r.Actions.SetMTPriority != nil {
		parts = append(parts, "mt_priority:"+strconv.Itoa(*r.Actions.SetMTPriority))
	}
	if r.Actions.ApplyIRMTemplate != "" {
		parts = append(parts, "irm:"+r.Actions.ApplyIRMTemplate)
	}
	return strings.Join(parts, "; ")
}

func (s *Server) parseUITransportRuleForm(r *http.Request) (directory.TransportRule, string) {
	scopeType, scopeID, ok := parseScopeValue(r.FormValue("scope"))
	if !ok {
		return directory.TransportRule{}, "transportRules.invalidScope"
	}
	priority := 100
	if rawP := strings.TrimSpace(r.FormValue("priority")); rawP != "" {
		if p, err := strconv.Atoi(rawP); err == nil {
			priority = p
		}
	}
	actions, errKey := buildUIActions(r)
	if errKey != "" {
		return directory.TransportRule{}, errKey
	}
	return directory.NormalizeTransportRule(directory.TransportRule{
		Name:           r.FormValue("name"),
		ScopeType:      scopeType,
		ScopeID:        scopeID,
		Priority:       priority,
		Enabled:        r.FormValue("enabled") != "off",
		Direction:      r.FormValue("direction"),
		StopProcessing: r.FormValue("stop_processing") == "on",
		Conditions: directory.TransportRuleConditions{
			Senders:              splitCommaList(r.FormValue("senders")),
			SenderDomains:        splitCommaList(r.FormValue("sender_domains")),
			Recipients:           splitCommaList(r.FormValue("recipients")),
			RecipientDomains:     splitCommaList(r.FormValue("recipient_domains")),
			SubjectContains:      splitCommaList(r.FormValue("subject_contains")),
			SubjectRegex:         r.FormValue("subject_regex"),
			BodyRegex:            r.FormValue("body_regex"),
			AttachmentExtensions: splitCommaList(r.FormValue("attachment_extensions")),
		},
		Actions: actions,
	}), ""
}

func buildUIActions(r *http.Request) (directory.TransportRuleActions, string) {
	actKind := r.FormValue("action_kind")
	if actKind == "set_mt_priority" {
		return buildUIMTPriorityAction(r)
	}
	if actKind == "apply_irm_template" {
		return buildUIApplyIRMAction(r)
	}
	var actions directory.TransportRuleActions
	switch actKind {
	case "block":
		actions.Block = true
		actions.RejectReason = r.FormValue("reject_reason")
	case "drop":
		actions.Drop = true
	case "moderate":
		actions.Moderate = true
		actions.Moderators = splitCommaList(r.FormValue("moderators"))
	case "redirect":
		actions.RedirectTo = splitCommaList(r.FormValue("targets"))
	case "bcc":
		actions.BccTo = splitCommaList(r.FormValue("targets"))
	case "add_header":
		actions.AddHeaders = buildUIAddHeaderAction(r)
	case "disclaimer":
		actions.Disclaimer = buildUIDisclaimerAction(r)
	default:
		return directory.TransportRuleActions{}, "transportRules.invalidAction"
	}
	return actions, ""
}

func buildUIApplyIRMAction(r *http.Request) (directory.TransportRuleActions, string) {
	tplID := strings.TrimSpace(r.FormValue("apply_irm_template"))
	if !directory.ValidIRMUUID(tplID) {
		return directory.TransportRuleActions{}, "transportRules.invalidIRMTemplate"
	}
	return directory.TransportRuleActions{ApplyIRMTemplate: tplID}, ""
}

func buildUIAddHeaderAction(r *http.Request) []directory.HeaderOp {
	name := strings.TrimSpace(r.FormValue("header_name"))
	if name == "" {
		return nil
	}
	return []directory.HeaderOp{{Name: name, Value: strings.TrimSpace(r.FormValue("header_value"))}}
}

func buildUIMTPriorityAction(r *http.Request) (directory.TransportRuleActions, string) {
	p, err := strconv.Atoi(strings.TrimSpace(r.FormValue("mt_priority")))
	if err != nil || p < -9 || p > 9 {
		return directory.TransportRuleActions{}, "transportRules.invalidPriority"
	}
	return directory.TransportRuleActions{SetMTPriority: &p}, ""
}

func buildUIDisclaimerAction(r *http.Request) *directory.DisclaimerOp {
	return &directory.DisclaimerOp{
		Location:       r.FormValue("disclaimer_location"),
		FallbackAction: r.FormValue("disclaimer_fallback"),
		HTML:           r.FormValue("disclaimer_html"),
		Text:           r.FormValue("disclaimer_text"),
	}
}

func parseScopeValue(raw string) (scopeType string, scopeID int64, ok bool) {
	kind, idStr, found := strings.Cut(strings.TrimSpace(raw), ":")
	if !found {
		return "", 0, false
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		return "", 0, false
	}
	return kind, id, true
}

func splitCommaList(raw string) []string {
	parts := strings.Split(raw, ",")
	var out []string
	for i := range parts {
		v := strings.TrimSpace(parts[i])
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parsePathInt64(w http.ResponseWriter, r *http.Request, param, label string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(param), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid "+label, http.StatusBadRequest)
		return 0, false
	}
	return id, true
}
