package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/sensitivity"
)

// SensitivityAutoLabelStore is the optional directory capability backing auto-label rule routes.
type SensitivityAutoLabelStore interface {
	ListSensitivityAutoLabelRules() ([]directory.SensitivityAutoLabelRule, error)
	ListSensitivityAutoLabelRulesForScopes(all bool, orgIDs, domainIDs []int64) ([]directory.SensitivityAutoLabelRule, error)
	GetSensitivityAutoLabelRule(id int64) (directory.SensitivityAutoLabelRule, bool, error)
	CreateSensitivityAutoLabelRule(r directory.SensitivityAutoLabelRule) (int64, error)
	UpdateSensitivityAutoLabelRule(r directory.SensitivityAutoLabelRule) (bool, error)
	DeleteSensitivityAutoLabelRule(id int64) (bool, error)
}

func (s *Server) sensitivityAutoLabelStore() (SensitivityAutoLabelStore, bool) {
	st, ok := s.dir.(SensitivityAutoLabelStore)
	return st, ok
}

func (s *Server) registerSensitivityAutoLabelRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/sensitivity-labels/auto-rules", s.protect(http.HandlerFunc(s.handleListSensitivityAutoRules)))
	mux.Handle("GET /admin/sensitivity-labels/auto-rules/{id}", s.protect(http.HandlerFunc(s.handleGetSensitivityAutoRule)))
	mux.Handle("POST /admin/sensitivity-labels/auto-rules", s.protect(http.HandlerFunc(s.handleCreateSensitivityAutoRule)))
	mux.Handle("PUT /admin/sensitivity-labels/auto-rules/{id}", s.protect(http.HandlerFunc(s.handleUpdateSensitivityAutoRule)))
	mux.Handle("DELETE /admin/sensitivity-labels/auto-rules/{id}", s.protect(http.HandlerFunc(s.handleDeleteSensitivityAutoRule)))
	mux.Handle("POST /admin/sensitivity-labels/auto-rules/test", s.protect(http.HandlerFunc(s.handleTestSensitivityAutoRules)))

	mux.HandleFunc("POST /admin/ui/sensitivity-labels/auto-rules", s.handleUICreateSensitivityAutoRule)
	mux.HandleFunc("POST /admin/ui/sensitivity-labels/auto-rules/{id}/toggle", s.handleUIToggleSensitivityAutoRule)
	mux.HandleFunc("POST /admin/ui/sensitivity-labels/auto-rules/{id}/delete", s.handleUIDeleteSensitivityAutoRule)
}

type autoLabelRuleView struct {
	ID         int64
	Priority   int
	Name       string
	ScopeLabel string
	Direction  string
	Mode       string
	LabelName  string
	Detectors  string
	Enabled    bool
	Editable   bool
}

func (s *Server) populateSensitivityAutoRules(r *http.Request, data map[string]any, labels []directory.SensitivityLabel) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		data["AutoRules"] = []autoLabelRuleView{}
		return
	}
	cl, authed := s.uiClaims(r)
	if !authed {
		return
	}
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		data["AutoRules"] = []autoLabelRuleView{}
		return
	}
	rules, err := st.ListSensitivityAutoLabelRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		data["AutoRules"] = []autoLabelRuleView{}
		return
	}
	orgNames, domNames := s.scopeNameMaps()
	opts := s.writableScopeOptions(sc, orgNames, domNames)
	labelNames := make(map[string]string, len(labels))
	for i := range labels {
		labelNames[strings.ToLower(labels[i].LabelUUID)] = labels[i].Name
	}
	data["AutoRules"] = buildAutoLabelRuleViews(rules, sc, orgNames, domNames, labelNames)
	data["AutoScopeOptions"] = opts
	data["AutoCanCreate"] = len(opts) > 0
}

func buildAutoLabelRuleViews(rules []directory.SensitivityAutoLabelRule, sc ruleAccessScopes, orgNames, domNames map[int64]string, labelNames map[string]string) []autoLabelRuleView {
	views := make([]autoLabelRuleView, 0, len(rules))
	for i := range rules {
		r := rules[i]
		lblName := labelNames[strings.ToLower(r.LabelUUID)]
		if lblName == "" {
			lblName = r.LabelUUID
		}
		views = append(views, autoLabelRuleView{
			ID:         r.ID,
			Priority:   r.Priority,
			Name:       r.Name,
			ScopeLabel: formatScopeLabel(r.ScopeType, r.ScopeID, orgNames, domNames),
			Direction:  r.Direction,
			Mode:       r.Mode,
			LabelName:  lblName,
			Detectors:  summarizeAutoDetectors(r.Detectors),
			Enabled:    r.Enabled,
			Editable:   sc.canWriteScope(r.ScopeType, r.ScopeID),
		})
	}
	return views
}

func summarizeAutoDetectors(d directory.AutoLabelDetectors) string {
	var parts []string
	if len(d.Builtin) > 0 {
		parts = append(parts, strings.Join(d.Builtin, ","))
	}
	if len(d.Keywords) > 0 {
		parts = append(parts, fmt.Sprintf("%d kw", len(d.Keywords)))
	}
	if len(d.Regexes) > 0 {
		parts = append(parts, fmt.Sprintf("%d regex", len(d.Regexes)))
	}
	if len(d.AttachmentExtensions) > 0 {
		parts = append(parts, strings.Join(d.AttachmentExtensions, ","))
	}
	if len(d.AttachmentMIMETypes) > 0 {
		parts = append(parts, strings.Join(d.AttachmentMIMETypes, ","))
	}
	return strings.Join(parts, ", ")
}

func (s *Server) handleListSensitivityAutoRules(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	rules, err := st.ListSensitivityAutoLabelRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not list auto-label rules", err, http.StatusInternalServerError)
		return
	}
	if rules == nil {
		rules = []directory.SensitivityAutoLabelRule{}
	}
	writeJSON(w, map[string]any{"rules": rules})
}

func (s *Server) handleGetSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	id, ok := parsePathInt64(w, r, "id", "auto-label rule id")
	if !ok {
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	rule, found, err := st.GetSensitivityAutoLabelRule(id)
	if err != nil {
		s.fail(w, "could not load auto-label rule", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "auto-label rule not found", http.StatusNotFound)
		return
	}
	if !sc.canReadScope(rule.ScopeType, rule.ScopeID) {
		http.Error(w, "forbidden: scope outside your authority", http.StatusForbidden)
		return
	}
	writeJSON(w, rule)
}

func decodeStrictAutoLabelRule(r *http.Request) (directory.SensitivityAutoLabelRule, error) {
	var in directory.SensitivityAutoLabelRule
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, err
	}
	return in, nil
}

func (s *Server) handleCreateSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	sc, err := s.callerComplianceScopes(cl.UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	in, err := decodeStrictAutoLabelRule(r)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := directory.ValidateSensitivityAutoLabelRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeSensitivityAutoLabelRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) {
		http.Error(w, "forbidden: scope outside your write authority", http.StatusForbidden)
		return
	}
	id, err := st.CreateSensitivityAutoLabelRule(in)
	if err != nil {
		s.fail(w, "could not create auto-label rule", err, http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_create", logging.Fields{
		"rule_id": id, "name": in.Name, "scope_type": in.ScopeType, "scope_id": in.ScopeID, "mode": in.Mode,
	})
	in.ID = id
	writeJSONStatus(w, http.StatusCreated, in)
}

func (s *Server) loadEditableAutoRule(w http.ResponseWriter, st SensitivityAutoLabelStore, userID, id int64) (ruleAccessScopes, directory.SensitivityAutoLabelRule, bool) {
	sc, err := s.callerComplianceScopes(userID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.SensitivityAutoLabelRule{}, false
	}
	existing, found, err := st.GetSensitivityAutoLabelRule(id)
	if err != nil {
		s.fail(w, "could not load auto-label rule", err, http.StatusInternalServerError)
		return ruleAccessScopes{}, directory.SensitivityAutoLabelRule{}, false
	}
	if !found {
		http.Error(w, "auto-label rule not found", http.StatusNotFound)
		return ruleAccessScopes{}, directory.SensitivityAutoLabelRule{}, false
	}
	if !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: scope outside your write authority", http.StatusForbidden)
		return ruleAccessScopes{}, directory.SensitivityAutoLabelRule{}, false
	}
	return sc, existing, true
}

func (s *Server) handleUpdateSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	id, ok := parsePathInt64(w, r, "id", "auto-label rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	sc, existing, loaded := s.loadEditableAutoRule(w, st, cl.UserID, id)
	if !loaded {
		return
	}
	in, err := decodeStrictAutoLabelRule(r)
	if err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	in.ID = id
	if err := directory.ValidateSensitivityAutoLabelRule(in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	in = directory.NormalizeSensitivityAutoLabelRule(in)
	if !sc.canWriteScope(in.ScopeType, in.ScopeID) || !sc.canWriteScope(existing.ScopeType, existing.ScopeID) {
		http.Error(w, "forbidden: scope outside your write authority", http.StatusForbidden)
		return
	}
	updated, err := st.UpdateSensitivityAutoLabelRule(in)
	if err != nil {
		s.fail(w, "could not update auto-label rule", err, http.StatusBadRequest)
		return
	}
	if !updated {
		http.Error(w, "auto-label rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_update", logging.Fields{
		"rule_id": id, "name": in.Name, "enabled": in.Enabled, "mode": in.Mode,
	})
	writeJSON(w, in)
}

func (s *Server) handleDeleteSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	id, ok := parsePathInt64(w, r, "id", "auto-label rule id")
	if !ok {
		return
	}
	cl := claimsOf(r)
	if _, _, loaded := s.loadEditableAutoRule(w, st, cl.UserID, id); !loaded {
		return
	}
	deleted, err := st.DeleteSensitivityAutoLabelRule(id)
	if err != nil {
		s.fail(w, "could not delete auto-label rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "auto-label rule not found", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_delete", logging.Fields{"rule_id": id})
	w.WriteHeader(http.StatusNoContent)
}

type autoLabelTestReq struct {
	Sender        string   `json:"sender"`
	Recipients    []string `json:"recipients"`
	Subject       string   `json:"subject"`
	Body          string   `json:"body"`
	ManualLabelID string   `json:"manual_label_id"`
	Direction     string   `json:"direction"`
	Raw           string   `json:"raw"`
}

func (s *Server) handleTestSensitivityAutoRules(w http.ResponseWriter, r *http.Request) {
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	lblStore, ok := s.sensitivityLabelStore()
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	sc, err := s.callerComplianceScopes(claimsOf(r).UserID, false)
	if err != nil {
		s.fail(w, "could not resolve scopes", err, http.StatusInternalServerError)
		return
	}
	if !sc.hasAnyRead() {
		http.Error(w, "forbidden: requires administrator scope", http.StatusForbidden)
		return
	}
	var in autoLabelTestReq
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	raw := []byte(in.Raw)
	if len(raw) == 0 {
		raw = []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
			strings.TrimSpace(in.Sender), strings.Join(in.Recipients, ", "), strings.TrimSpace(in.Subject), in.Body))
	}
	rules, err := st.ListSensitivityAutoLabelRulesForScopes(sc.allRead, sc.orgReadIDs, sc.domReadIDs)
	if err != nil {
		s.fail(w, "could not load auto-label rules", err, http.StatusInternalServerError)
		return
	}
	prov, ok := lblStore.(sensitivity.Provider)
	if !ok {
		http.Error(w, "sensitivity labels unavailable", http.StatusNotImplemented)
		return
	}
	res, err := sensitivity.EvaluateAutoLabelWithRules(prov, rules, sensitivity.AutoLabelInput{
		Sender: in.Sender, Recipients: in.Recipients, Raw: raw,
		ManualLabelUUID: in.ManualLabelID, Direction: in.Direction,
		Resolver: adminDLPDomainResolver{dir: s.dir},
	})
	if err != nil {
		s.fail(w, "could not evaluate auto-label rules", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

func (s *Server) handleUICreateSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	scopeType, scopeID, validScope := parseScopeValue(r.PostFormValue("scope"))
	if !validScope || !sc.canWriteScope(scopeType, scopeID) {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	in := parseAutoLabelRuleForm(r, scopeType, scopeID)
	if err := directory.ValidateSensitivityAutoLabelRule(in); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	id, err := st.CreateSensitivityAutoLabelRule(in)
	if err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_create", logging.Fields{"rule_id": id, "name": in.Name})
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.autoCreated"))
}

func parseAutoLabelRuleForm(r *http.Request, scopeType string, scopeID int64) directory.SensitivityAutoLabelRule {
	return directory.SensitivityAutoLabelRule{
		Name:           strings.TrimSpace(r.PostFormValue("name")),
		ScopeType:      scopeType,
		ScopeID:        scopeID,
		Priority:       formIntDefault(r, "priority", 100),
		Enabled:        true,
		Direction:      strings.TrimSpace(r.PostFormValue("direction")),
		Mode:           strings.TrimSpace(r.PostFormValue("mode")),
		LabelUUID:      strings.TrimSpace(r.PostFormValue("label_uuid")),
		AllowDowngrade: r.PostFormValue("allow_downgrade") == "1",
		OverrideManual: r.PostFormValue("override_manual") == "1",
		StopProcessing: r.PostFormValue("stop_processing") == "1",
		NotifyUser:     r.PostFormValue("notify_user") == "1",
		PolicyTip:      strings.TrimSpace(r.PostFormValue("policy_tip")),
		Detectors: directory.AutoLabelDetectors{
			Builtin:              splitCSVList(r.PostFormValue("builtins")),
			Keywords:             splitLinesList(r.PostFormValue("keywords")),
			Regexes:              splitLinesList(r.PostFormValue("regexes")),
			MinMatches:           formIntDefault(r, "min_matches", 1),
			ScanAttachments:      r.PostFormValue("scan_attachments") == "1",
			AttachmentExtensions: splitCSVList(r.PostFormValue("attachment_extensions")),
			AttachmentMIMETypes:  splitCSVList(r.PostFormValue("attachment_mime_types")),
		},
	}
}

func splitLinesList(raw string) []string {
	var out []string
	for line := range strings.SplitSeq(raw, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) handleUIToggleSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	cur, found, err := st.GetSensitivityAutoLabelRule(id)
	if err != nil || !found || !sc.canWriteScope(cur.ScopeType, cur.ScopeID) {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	cur.Enabled = !cur.Enabled
	if _, err := st.UpdateSensitivityAutoLabelRule(cur); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoSaveFailed"))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_toggle", logging.Fields{"rule_id": id, "enabled": cur.Enabled})
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.autoUpdated"))
}

func (s *Server) handleUIDeleteSensitivityAutoRule(w http.ResponseWriter, r *http.Request) {
	cl, sc, ok := s.uiComplianceRuleAction(w, r, false)
	if !ok {
		return
	}
	st, ok := s.sensitivityAutoLabelStore()
	if !ok {
		http.Error(w, "sensitivity auto-label rules unavailable", http.StatusNotImplemented)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoDeleteFailed"))
		return
	}
	cur, found, err := st.GetSensitivityAutoLabelRule(id)
	if err != nil || !found || !sc.canWriteScope(cur.ScopeType, cur.ScopeID) {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoDeleteFailed"))
		return
	}
	if _, err := st.DeleteSensitivityAutoLabelRule(id); err != nil {
		s.renderSensitivityPage(w, r, errorNotice("sensitivityLabels.autoDeleteFailed"))
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "sensitivity.auto_rule_delete", logging.Fields{"rule_id": id})
	s.renderSensitivityPage(w, r, okNotice("sensitivityLabels.autoDeleted"))
}
