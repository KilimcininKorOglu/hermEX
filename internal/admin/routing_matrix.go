package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/routingmatrix"
)

func (s *Server) registerRoutingMatrixRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/routing-matrix", s.protect(http.HandlerFunc(s.handleListRoutingRules)))
	mux.Handle("POST /admin/routing-matrix", s.protect(http.HandlerFunc(s.handleCreateRoutingRule)))
	mux.Handle("POST /admin/routing-matrix/simulate", s.protect(http.HandlerFunc(s.handleSimulateRoutingRule)))
	mux.Handle("GET /admin/routing-matrix/hits", s.protect(http.HandlerFunc(s.handleListRoutingHits)))
	mux.Handle("GET /admin/routing-matrix/stats", s.protect(http.HandlerFunc(s.handleRoutingMatrixStats)))
	mux.Handle("GET /admin/routing-matrix/{id}", s.protect(http.HandlerFunc(s.handleGetRoutingRule)))
	mux.Handle("PUT /admin/routing-matrix/{id}", s.protect(http.HandlerFunc(s.handleUpdateRoutingRule)))
	mux.Handle("DELETE /admin/routing-matrix/{id}", s.protect(http.HandlerFunc(s.handleDeleteRoutingRule)))

	mux.HandleFunc("GET /admin/ui/routing-matrix", s.handleUIRoutingMatrixPage)
	mux.HandleFunc("POST /admin/ui/routing-matrix", s.handleUICreateRoutingRule)
	mux.HandleFunc("POST /admin/ui/routing-matrix/simulate", s.handleUISimulateRoutingRule)
	mux.HandleFunc("POST /admin/ui/routing-matrix/{id}/toggle", s.handleUIToggleRoutingRule)
	mux.HandleFunc("POST /admin/ui/routing-matrix/{id}/delete", s.handleUIDeleteRoutingRule)
}

type routingRuleSimulateInput struct {
	Recipient  string `json:"recipient"`
	Sender     string `json:"sender,omitempty"`
	IsExisting bool   `json:"is_existing,omitempty"`
}

func (s *Server) handleListRoutingRules(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "could not resolve scope", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	list, err := s.dir.ListRecipientRoutingRules(all, domIDs)
	if err != nil {
		s.fail(w, "could not list routing rules", err, http.StatusInternalServerError)
		return
	}
	if domParam := strings.TrimSpace(r.URL.Query().Get("domain_id")); domParam != "" {
		domID, pErr := strconv.ParseInt(domParam, 10, 64)
		if pErr != nil || domID <= 0 {
			http.Error(w, "invalid domain_id", http.StatusBadRequest)
			return
		}
		list = filterRoutingRulesByDomain(list, domID)
	}
	writeJSON(w, list)
}

func filterRoutingRulesByDomain(list []directory.RecipientRoutingRule, domID int64) []directory.RecipientRoutingRule {
	out := make([]directory.RecipientRoutingRule, 0, len(list))
	for i := range list {
		if list[i].DomainID == domID {
			out = append(out, list[i])
		}
	}
	return out
}

func (s *Server) handleGetRoutingRule(w http.ResponseWriter, r *http.Request) {
	rule, ok := s.loadRoutingRuleFor(w, r, false)
	if !ok {
		return
	}
	writeJSON(w, rule)
}

func (s *Server) loadRoutingRuleFor(w http.ResponseWriter, r *http.Request, write bool) (directory.RecipientRoutingRule, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid routing rule id", http.StatusBadRequest)
		return directory.RecipientRoutingRule{}, false
	}
	rule, found, err := s.dir.GetRecipientRoutingRule(id)
	if err != nil {
		s.fail(w, "could not load routing rule", err, http.StatusInternalServerError)
		return directory.RecipientRoutingRule{}, false
	}
	if !found {
		http.Error(w, "routing rule not found", http.StatusNotFound)
		return directory.RecipientRoutingRule{}, false
	}
	perms := s.adminPerms(claimsOf(r).UserID)
	allowed := domainReadAllowed(perms, rule.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, rule.DomainID)
	}
	if !allowed {
		http.Error(w, "forbidden: domain outside admin scope", http.StatusForbidden)
		return directory.RecipientRoutingRule{}, false
	}
	return rule, true
}

func (s *Server) handleCreateRoutingRule(w http.ResponseWriter, r *http.Request) {
	var in directory.RecipientRoutingRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if in.DomainID <= 0 {
		http.Error(w, "domain_id is required", http.StatusBadRequest)
		return
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), in.DomainID) {
		http.Error(w, "forbidden: domain outside admin scope", http.StatusForbidden)
		return
	}
	saved, err := s.dir.CreateRecipientRoutingRule(in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.create", TargetType: "routing_rule",
		Target: saved.Name, DomainID: saved.DomainID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"rule_id": saved.ID, "domain_mode": saved.DomainMatchMode, "target_type": saved.TargetType}),
	})
	writeJSONStatus(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateRoutingRule(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadRoutingRuleFor(w, r, true)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&raw); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	merged, err := mergeRoutingRulePatch(cur, raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !domainWriteAllowed(s.adminPerms(claimsOf(r).UserID), merged.DomainID) {
		http.Error(w, "forbidden: domain outside admin scope", http.StatusForbidden)
		return
	}
	updated, found, err := s.dir.UpdateRecipientRoutingRule(merged)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !found {
		http.Error(w, "routing rule not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.update", TargetType: "routing_rule",
		Target: updated.Name, DomainID: updated.DomainID,
		DetailsJSON: encodeSanitizedDetails(map[string]any{"rule_id": updated.ID, "enabled": updated.Enabled, "target_type": updated.TargetType}),
	})
	writeJSON(w, updated)
}

func mergeRoutingRulePatch(cur directory.RecipientRoutingRule, raw map[string]json.RawMessage) (directory.RecipientRoutingRule, error) {
	data, err := json.Marshal(cur)
	if err != nil {
		return cur, err
	}
	var base map[string]json.RawMessage
	if err := json.Unmarshal(data, &base); err != nil {
		return cur, err
	}
	for k, v := range raw {
		if k == "id" || k == "created_at" || k == "hit_count" || k == "last_hit_at" {
			continue
		}
		base[k] = v
	}
	mergedBytes, err := json.Marshal(base)
	if err != nil {
		return cur, err
	}
	var out directory.RecipientRoutingRule
	if err := json.Unmarshal(mergedBytes, &out); err != nil {
		return cur, err
	}
	out.ID = cur.ID
	return out, nil
}

func (s *Server) handleDeleteRoutingRule(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadRoutingRuleFor(w, r, true)
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteRecipientRoutingRule(cur.ID)
	if err != nil {
		s.fail(w, "could not delete routing rule", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "routing rule not found", http.StatusNotFound)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.delete", TargetType: "routing_rule",
		Target: cur.Name, DomainID: cur.DomainID,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSimulateRoutingRule(w http.ResponseWriter, r *http.Request) {
	var in routingRuleSimulateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	res, err := s.evaluateRoutingSimulation(claimsOf(r).UserID, in)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func (s *Server) evaluateRoutingSimulation(userID int64, in routingRuleSimulateInput) (map[string]any, error) {
	rcpt := strings.ToLower(strings.TrimSpace(in.Recipient))
	_, dom, ok := strings.Cut(rcpt, "@")
	if !ok || dom == "" {
		return nil, errString("valid recipient email address is required")
	}
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(userID)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, errString("forbidden")
	}
	rules, err := s.dir.ListActiveRecipientRoutingRulesForDomain(dom)
	if err != nil {
		return nil, err
	}
	scoped := filterRulesByScope(rules, all, domIDs)
	matches := routingmatrix.Evaluate(scoped, routingmatrix.EvalInput{
		Recipient:  rcpt,
		Sender:     strings.TrimSpace(in.Sender),
		IsExisting: in.IsExisting,
	})
	return map[string]any{
		"recipient": rcpt,
		"sender":    strings.TrimSpace(in.Sender),
		"matched":   len(matches) > 0,
		"matches":   matches,
	}, nil
}

type simpleErr string

func (e simpleErr) Error() string { return string(e) }

func errString(msg string) error { return simpleErr(msg) }

func filterRulesByScope(rules []directory.RecipientRoutingRule, all bool, domIDs []int64) []directory.RecipientRoutingRule {
	if all {
		return rules
	}
	allowed := make(map[int64]bool, len(domIDs))
	for i := range domIDs {
		allowed[domIDs[i]] = true
	}
	out := make([]directory.RecipientRoutingRule, 0, len(rules))
	for i := range rules {
		if allowed[rules[i].DomainID] {
			out = append(out, rules[i])
		}
	}
	return out
}

func (s *Server) handleListRoutingHits(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "could not resolve scope", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f := parseRoutingHitFilter(r, all, domIDs)
	hits, err := s.dir.ListRecipientRoutingHits(f)
	if err != nil {
		s.fail(w, "could not list routing hits", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, hits)
}

func parseRoutingHitFilter(r *http.Request, all bool, domIDs []int64) directory.RecipientRoutingHitFilter {
	f := directory.RecipientRoutingHitFilter{
		AllScopes: all,
		DomainIDs: domIDs,
		Recipient: strings.TrimSpace(r.URL.Query().Get("recipient")),
		Limit:     100,
	}
	if rawRule := strings.TrimSpace(r.URL.Query().Get("rule_id")); rawRule != "" {
		if id, err := strconv.ParseInt(rawRule, 10, 64); err == nil && id > 0 {
			f.RuleID = id
		}
	}
	if rawLim := strings.TrimSpace(r.URL.Query().Get("limit")); rawLim != "" {
		if n, err := strconv.Atoi(rawLim); err == nil && n > 0 && n <= 500 {
			f.Limit = n
		}
	}
	return f
}

func (s *Server) handleRoutingMatrixStats(w http.ResponseWriter, r *http.Request) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "could not resolve scope", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	hours := 24
	if rawH := strings.TrimSpace(r.URL.Query().Get("hours")); rawH != "" {
		if h, pErr := strconv.Atoi(rawH); pErr == nil && h > 0 && h <= 8760 {
			hours = h
		}
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Unix()
	stats, err := s.dir.GetRecipientRoutingStats(all, domIDs, since)
	if err != nil {
		s.fail(w, "could not load routing stats", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, stats)
}
