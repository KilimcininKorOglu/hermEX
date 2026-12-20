package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (s *Server) handleUIRoutingMatrixPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	s.renderRoutingMatrixUI(w, r, cl, "", "", nil)
}

func (s *Server) buildRoutingMatrixPageData(r *http.Request, cl claims, noticeKey, errKey string, simResult map[string]any) (map[string]any, bool, error) {
	all, domIDs, _, allowed, err := s.callerAntiBECReadScope(cl.UserID)
	if err != nil || !allowed {
		return nil, allowed, err
	}
	_, _, _, canWrite, err := s.callerAntiBECWriteScope(cl.UserID)
	if err != nil {
		return nil, true, err
	}
	rules, err := s.dir.ListRecipientRoutingRules(all, domIDs)
	if err != nil {
		return nil, true, err
	}
	hits, err := s.dir.ListRecipientRoutingHits(directory.RecipientRoutingHitFilter{AllScopes: all, DomainIDs: domIDs, Limit: 50})
	if err != nil {
		return nil, true, err
	}
	since := time.Now().UTC().Add(-24 * time.Hour).Unix()
	stats, err := s.dir.GetRecipientRoutingStats(all, domIDs, since)
	if err != nil {
		return nil, true, err
	}
	domains, inboundRoutes := s.loadRoutingFormOptions(cl.UserID, all, domIDs)
	return map[string]any{
		"Nav": "routingMatrix", "CSRF": csrfCookieValue(r),
		"IsSysAdmin": s.isSystemAdmin(cl.UserID), "CanWrite": canWrite,
		"Rules": rules, "Hits": hits, "Stats": stats,
		"Domains": domains, "InboundRoutes": inboundRoutes,
		"SimResult": simResult, "Notice": noticeKey, "Error": errKey,
	}, true, nil
}

func (s *Server) loadRoutingFormOptions(userID int64, all bool, domIDs []int64) ([]directory.DomainInfo, []directory.InboundRoute) {
	domList, err := s.dir.ListDomains()
	var scopedDoms []directory.DomainInfo
	if err == nil {
		perms := s.adminPerms(userID)
		for i := range domList {
			if domainWriteAllowed(perms, domList[i].ID) {
				scopedDoms = append(scopedDoms, domList[i])
			}
		}
	}
	routes, rErr := s.dir.ListInboundRoutes(all, domIDs)
	if rErr != nil {
		routes = nil
	}
	return scopedDoms, routes
}

func (s *Server) renderRoutingMatrixUI(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string, simResult map[string]any) {
	data, allowed, err := s.buildRoutingMatrixPageData(r, cl, noticeKey, errKey, simResult)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "routing_matrix.html", data)
}

func (s *Server) routingMatrixUIActionAuth(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return claims{}, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return claims{}, false
	}
	if !validFormOrHeaderCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func (s *Server) handleUICreateRoutingRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.routingMatrixUIActionAuth(w, r)
	if !ok {
		return
	}
	in, err := parseRoutingRuleForm(r)
	if err != nil || !domainWriteAllowed(s.adminPerms(cl.UserID), in.DomainID) {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.createFailed", nil)
		return
	}
	saved, err := s.dir.CreateRecipientRoutingRule(in)
	if err != nil {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.createFailed", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.create", TargetType: "routing_rule",
		Target: saved.Name, DomainID: saved.DomainID,
	})
	s.renderRoutingMatrixUI(w, r, cl, "routingMatrixUi.ruleCreated", "", nil)
}

func parseRoutingRuleForm(r *http.Request) (directory.RecipientRoutingRule, error) {
	domID, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("domain_id")), 10, 64)
	if err != nil || domID <= 0 {
		return directory.RecipientRoutingRule{}, errString("invalid domain_id")
	}
	prio := 100
	if raw := strings.TrimSpace(r.FormValue("priority")); raw != "" {
		if p, pErr := strconv.Atoi(raw); pErr == nil {
			prio = p
		}
	}
	in := directory.RecipientRoutingRule{
		DomainID:        domID,
		Name:            r.FormValue("name"),
		Priority:        prio,
		Enabled:         true,
		DomainMatchMode: r.FormValue("domain_match_mode"),
		DomainPattern:   r.FormValue("domain_pattern"),
		LocalMatchMode:  r.FormValue("local_match_mode"),
		LocalPattern:    r.FormValue("local_pattern"),
		SenderPattern:   r.FormValue("sender_pattern"),
		ApplyToExisting: r.FormValue("apply_to_existing") == "1",
		DeliveryMode:    r.FormValue("delivery_mode"),
		TargetType:      r.FormValue("target_type"),
		TargetValue:     r.FormValue("target_value"),
		TargetFolder:    r.FormValue("target_folder"),
		RejectReason:    r.FormValue("reject_reason"),
		AddHeadersJSON:  buildHeadersJSONFromForm(r.FormValue("add_headers")),
		StopProcessing:  r.FormValue("stop_processing") == "1",
		Note:            r.FormValue("note"),
	}
	if rawRoute := strings.TrimSpace(r.FormValue("target_inbound_route_id")); rawRoute != "" {
		if id, rErr := strconv.ParseInt(rawRoute, 10, 64); rErr == nil && id > 0 {
			in.TargetInboundRouteID = &id
		}
	}
	if rawRelayPrio := strings.TrimSpace(r.FormValue("relay_priority")); rawRelayPrio != "" {
		if rp, rErr := strconv.Atoi(rawRelayPrio); rErr == nil {
			in.RelayPriority = &rp
		}
	}
	return in, nil
}

func buildHeadersJSONFromForm(raw string) string {
	lines := strings.Split(raw, "\n")
	out := map[string]string{}
	for i := range lines {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if len(out) == 0 {
		return "{}"
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func (s *Server) handleUIToggleRoutingRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.routingMatrixUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.invalidRule", nil)
		return
	}
	cur, found, err := s.dir.GetRecipientRoutingRule(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), cur.DomainID) {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.invalidRule", nil)
		return
	}
	cur.Enabled = !cur.Enabled
	if _, _, err := s.dir.UpdateRecipientRoutingRule(cur); err != nil {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.saveFailed", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.toggle", TargetType: "routing_rule",
		Target: cur.Name, DomainID: cur.DomainID,
	})
	s.renderRoutingMatrixUI(w, r, cl, "routingMatrixUi.ruleUpdated", "", nil)
}

func (s *Server) handleUIDeleteRoutingRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.routingMatrixUIActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.invalidRule", nil)
		return
	}
	cur, found, err := s.dir.GetRecipientRoutingRule(id)
	if err != nil || !found || !domainWriteAllowed(s.adminPerms(cl.UserID), cur.DomainID) {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.invalidRule", nil)
		return
	}
	if _, err := s.dir.DeleteRecipientRoutingRule(id); err != nil {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.saveFailed", nil)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category: "mailflow", Action: "routing_matrix.delete", TargetType: "routing_rule",
		Target: cur.Name, DomainID: cur.DomainID,
	})
	s.renderRoutingMatrixUI(w, r, cl, "routingMatrixUi.ruleDeleted", "", nil)
}

func (s *Server) handleUISimulateRoutingRule(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.routingMatrixUIActionAuth(w, r)
	if !ok {
		return
	}
	res, err := s.evaluateRoutingSimulation(cl.UserID, routingRuleSimulateInput{
		Recipient:  r.FormValue("recipient"),
		Sender:     r.FormValue("sender"),
		IsExisting: r.FormValue("is_existing") == "1",
	})
	if err != nil {
		s.renderRoutingMatrixUI(w, r, cl, "", "routingMatrixUi.simFailed", nil)
		return
	}
	s.renderRoutingMatrixUI(w, r, cl, "", "", res)
}
