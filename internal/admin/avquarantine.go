package admin

import (
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/logging"
)

// avQuarantineView is one quarantine record formatted for the panel.
type avQuarantineView struct {
	When       stamp
	Direction  string
	From       string
	Recipients string
	Subject    string
	Virus      string
	Status     string
}

// uiScopedDomainsPage gates a domain-scoped UI page: no session redirects to
// login, and a caller with no readable domain gets 403. It returns the caller's
// read scope (all=true for a system admin, otherwise the specific domain ids) so
// the handler can filter rows. ok=false means a response was already written.
func (s *Server) uiScopedDomainsPage(w http.ResponseWriter, r *http.Request) (all bool, ids map[int64]bool, ok bool) {
	cl, authed := s.uiClaims(r)
	if !authed {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return false, nil, false
	}
	all, ids = s.scopedReadDomains(cl.UserID)
	if !all && len(ids) == 0 {
		http.Error(w, "forbidden: requires a domain administrator", http.StatusForbidden)
		return false, nil, false
	}
	return all, ids, true
}

func (s *Server) uiQuarantineDomainsPage(w http.ResponseWriter, r *http.Request) (all bool, ids map[int64]bool, ok bool) {
	cl, authed := s.uiClaims(r)
	if !authed {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return false, nil, false
	}
	if s.canReadQuarantine(cl.UserID) {
		return true, nil, true
	}
	all, ids = s.scopedReadDomains(cl.UserID)
	if !all && len(ids) == 0 {
		http.Error(w, "forbidden: requires a quarantine or domain administrator", http.StatusForbidden)
		return false, nil, false
	}
	return all, ids, true
}

// handleUIAVQuarantine renders the antivirus quarantine page. A system admin or
// QuarantineOperator sees every held message; a domain admin sees only their
// domains' (scopedReadDomains drives the row filter).
func (s *Server) handleUIAVQuarantine(w http.ResponseWriter, r *http.Request) {
	all, ids, ok := s.uiQuarantineDomainsPage(w, r)
	if !ok {
		return
	}
	recs, err := s.dir.ListQuarantine(domainIDList(ids), all, 200)
	errMsg := ""
	if err != nil {
		errMsg = s.notice("avQuarantine.unread", err)
	}
	c := requestClock(r)
	views := make([]avQuarantineView, 0, len(recs))
	for _, rec := range recs {
		views = append(views, avQuarantineView{
			When:       c.unix(rec.CreatedAt),
			Direction:  rec.Direction,
			From:       rec.MailFrom,
			Recipients: strings.Join(rec.Recipients, ", "),
			Subject:    rec.Subject,
			Virus:      rec.VirusName,
			Status:     rec.Status,
		})
	}
	s.render(w, r, "avquarantine.html", map[string]any{
		"Nav": "avquarantine", "Items": views, "Error": errMsg,
	})

}

// domainIDList flattens a scopedReadDomains id set into a slice for ListQuarantine.
func domainIDList(ids map[int64]bool) []int64 {
	out := make([]int64, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

// handleUISaveDomainAVScan stores a domain's antivirus inbound/outbound scan
// toggles from the domain-detail form (a system administrator action, like the
// domain's other settings), returning the shared save-status partial for htmx.
func (s *Server) handleUISaveDomainAVScan(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	data := map[string]any{}
	id, err := strconv.ParseInt(r.PathValue("domainID"), 10, 64)
	if err != nil {
		data["Error"] = "domains.invalidID"
		s.render(w, r, "user-status", data)
		return
	}
	dd, found, err := s.dir.GetDomain(id)
	switch {
	case err != nil:
		data["Error"] = s.notice(domainUnread, err)
	case !found:
		data["Error"] = "domains.noSuchDomain"
	default:
		oldIn, oldOut, oldErr := s.dir.GetDomainAVScan(dd.Name)
		inbound := r.PostFormValue("av_scan_inbound") == "on"
		outbound := r.PostFormValue("av_scan_outbound") == "on"
		if err := s.dir.SetDomainAVScan(dd.Name, inbound, outbound); err != nil {
			data["Error"] = s.notice("domainDetail.avFailed", err)
		} else {
			data["Saved"] = true
			s.auditSettingChangeReq(r, cl.Login, "av_scan", logging.Fields{
				"domain": dd.Name, "old_inbound": auditOld(oldIn, oldErr), "new_inbound": inbound,
				"old_outbound": auditOld(oldOut, oldErr), "new_outbound": outbound,
			})
		}
	}
	s.render(w, r, "user-status", data)
}
