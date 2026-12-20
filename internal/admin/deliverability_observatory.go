package admin

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var (
	obsAllowedDays       = []int{1, 7, 30, 90}
	obsAllowedDirections = []string{"inbound", "outbound", "client"}
	obsAllowedProtocols  = []string{"smtp", "submission", "relay", "https", "imap", "pop3", "sieve", "implicit_tls"}
)

func (s *Server) registerDeliverabilityRoutes(mux *http.ServeMux) {
	mux.Handle("GET /admin/deliverability/observatory", s.protect(http.HandlerFunc(s.handleDeliverabilityObservatory)))
	mux.HandleFunc("GET /admin/ui/deliverability-observatory", s.handleUIDeliverabilityObservatory)
}

func (s *Server) handleDeliverabilityObservatory(w http.ResponseWriter, r *http.Request) {
	filter, status, errMsg := s.buildObservatoryFilter(claimsOf(r), r.URL.Query())
	if errMsg != "" {
		http.Error(w, errMsg, status)
		return
	}
	rep, err := s.dir.GetDeliverabilityObservatory(filter)
	if err != nil {
		s.fail(w, "could not load deliverability observatory", err, http.StatusInternalServerError)
		return
	}
	if !filter.IncludeWarmup {
		rep.WarmupIPs = nil
	}
	writeJSON(w, rep)
}

func (s *Server) handleUIDeliverabilityObservatory(w http.ResponseWriter, r *http.Request) {
	all, allowed, ok := s.uiScopedDomainsPage(w, r)
	if !ok {
		return
	}
	cl, hasClaims := s.uiClaims(r)
	if !hasClaims {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	filter, _, errMsg := s.buildObservatoryFilter(cl, r.URL.Query())
	if errMsg != "" {
		filter = directory.DeliverabilityFilter{
			Days: 7, AllScopes: all, DomainIDs: domainIDList(allowed), IncludeWarmup: all,
		}
	}
	rep, err := s.dir.GetDeliverabilityObservatory(filter)
	domains, domErr := s.reportDomains(all, allowed)
	if !all {
		rep.WarmupIPs = nil
	}
	data := map[string]any{
		"Nav":              "deliverabilityObservatory",
		"CSRF":             csrfCookieValue(r),
		"Days":             filter.Days,
		"SelectedDomainID": filter.DomainID,
		"Direction":        filter.Direction,
		"Protocol":         filter.Protocol,
		"Domains":          domains,
		"Report":           rep,
		"IsSystemAdmin":    all,
	}
	if err != nil || domErr != nil {
		data["LoadError"] = "delivObs.unread"
	}
	tpl := "deliverability_observatory.html"
	if r.Header.Get("HX-Request") == "true" {
		tpl = "delivobs-panel"
	}
	s.render(w, r, tpl, data)
}

func (s *Server) buildObservatoryFilter(cl claims, q url.Values) (directory.DeliverabilityFilter, int, string) {
	all, allowed := s.scopedReadDomains(cl.UserID)
	if !all && len(allowed) == 0 {
		return directory.DeliverabilityFilter{}, http.StatusForbidden, "forbidden"
	}
	days, err := parseObsDays(q.Get("days"))
	if err != nil {
		return directory.DeliverabilityFilter{}, http.StatusBadRequest, err.Error()
	}
	domID, err := parseObsDomainID(q.Get("domain_id"))
	if err != nil {
		return directory.DeliverabilityFilter{}, http.StatusBadRequest, err.Error()
	}
	if domID > 0 && !all && !allowed[domID] {
		return directory.DeliverabilityFilter{}, http.StatusForbidden, "forbidden: domain outside your scope"
	}
	dirVal, protoVal, err := parseObsDirProto(q.Get("direction"), q.Get("protocol"))
	if err != nil {
		return directory.DeliverabilityFilter{}, http.StatusBadRequest, err.Error()
	}
	return directory.DeliverabilityFilter{
		Days:          days,
		AllScopes:     all,
		DomainIDs:     domainIDList(allowed),
		DomainID:      domID,
		Direction:     dirVal,
		Protocol:      protoVal,
		IncludeWarmup: all,
	}, http.StatusOK, ""
}

func parseObsDays(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 7, nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil || !slices.Contains(obsAllowedDays, v) {
		return 0, fmt.Errorf("invalid days %q (expected 1, 7, 30, or 90)", raw)
	}
	return v, nil
}

func parseObsDomainID(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid domain_id %q", raw)
	}
	return id, nil
}

func parseObsDirProto(rawDir, rawProto string) (string, string, error) {
	d := strings.ToLower(strings.TrimSpace(rawDir))
	if d != "" && !slices.Contains(obsAllowedDirections, d) {
		return "", "", fmt.Errorf("invalid direction %q", rawDir)
	}
	p := strings.ToLower(strings.TrimSpace(rawProto))
	if p != "" && !slices.Contains(obsAllowedProtocols, p) {
		return "", "", fmt.Errorf("invalid protocol %q", rawProto)
	}
	return d, p, nil
}

func buildDeliverabilityQueryPath(in mcpDeliverabilityObsIn) string {
	q := url.Values{}
	if in.Days > 0 {
		q.Set("days", strconv.Itoa(in.Days))
	}
	if in.DomainID > 0 {
		q.Set("domain_id", strconv.FormatInt(in.DomainID, 10))
	}
	if in.Direction != "" {
		q.Set("direction", in.Direction)
	}
	if in.Protocol != "" {
		q.Set("protocol", in.Protocol)
	}
	if enc := q.Encode(); enc != "" {
		return "/admin/deliverability/observatory?" + enc
	}
	return "/admin/deliverability/observatory"
}
