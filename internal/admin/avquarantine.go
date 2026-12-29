package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/quarantine"
)

// avQuarantineView is one quarantine record formatted for the panel.
type avQuarantineView struct {
	ID                   int64
	When                 stamp
	Expires              stamp
	Direction            string
	From                 string
	Recipients           string
	Subject              string
	Virus                string
	InfectedFile         string
	Size                 string
	Status               string
	ReleaseRequestStatus string
	ReleaseRequestedBy   string
	ReleaseRequestReason string
	DecidedBy            string
	DecisionReason       string
}

// uiScopedDomainsPage gates a domain-scoped UI page: no session redirects to
// login, and a caller with no readable domain gets 403.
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

func (s *Server) uiQuarantinePage(w http.ResponseWriter, r *http.Request) (cl claims, all bool, ids []int64, ok bool) {
	var authed bool
	cl, authed = s.uiClaims(r)
	if !authed {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return claims{}, false, nil, false
	}
	var allowed bool
	var err error
	all, ids, allowed, err = s.callerQuarantineReadScope(cl.UserID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return claims{}, false, nil, false
	}
	if !allowed {
		http.Error(w, "forbidden: requires a quarantine or domain administrator", http.StatusForbidden)
		return claims{}, false, nil, false
	}
	return cl, all, ids, true
}

// handleUIAVQuarantine renders the antivirus quarantine page with status/request
// filters, global settings card (SystemAdmin write), and per-item actions
// (QuarantineOperator or SystemAdmin only).
func (s *Server) handleUIAVQuarantine(w http.ResponseWriter, r *http.Request) {
	cl, all, ids, ok := s.uiQuarantinePage(w, r)
	if !ok {
		return
	}
	s.renderAVQuarantinePage(w, r, cl, all, ids, panelNotice{})
}

func (s *Server) renderAVQuarantinePage(w http.ResponseWriter, r *http.Request, cl claims, all bool, ids []int64, notice panelNotice) {
	statusFilter, reqOnly := parseAVQuarantineFilterQuery(r)
	recs, err := s.dir.ListQuarantineFiltered(directory.AVQuarantineFilter{
		DomainIDs:    ids,
		All:          all,
		Status:       statusFilter,
		RequestsOnly: reqOnly,
		Limit:        200,
	})
	errMsg := ""
	if err != nil {
		errMsg = s.notice("avQuarantine.unread", err)
	}
	settings, cfgErr := s.dir.GetAVQuarantineSettings()
	if cfgErr != nil && errMsg == "" {
		errMsg = s.notice("avQuarantine.unread", cfgErr)
	}
	archPolicy, archErr := s.dir.GetArchivePolicySettings()
	if archErr != nil && errMsg == "" {
		errMsg = s.notice("avQuarantine.unread", archErr)
	}
	s.render(w, r, "avquarantine.html", map[string]any{
		"Nav":           "avquarantine",
		"Items":         buildAVQuarantineViews(r, recs),
		"StatusFilter":  statusFilter,
		"RequestsOnly":  reqOnly,
		"CanOperate":    s.canOperateQuarantine(cl.UserID),
		"IsSysAdmin":    s.isSystemAdmin(cl.UserID),
		"Settings":      settings,
		"ArchivePolicy": archPolicy,
		"ArchiveMaxMiB": max(archPolicy.MaxUncompressedBytes/(1024*1024), 1),
		"CSRF":          csrfCookieValue(r),
		"Notice":        notice,
		"Error":         errMsg,
	})
}

func parseAVQuarantineFilterQuery(r *http.Request) (status string, reqOnly bool) {
	q := strings.TrimSpace(r.URL.Query().Get("status"))
	switch q {
	case directory.AVStatusHeld, directory.AVStatusReleased:
		status = q
	case "requests":
		reqOnly = true
		status = directory.AVStatusHeld
	}
	if r.URL.Query().Get("requests") == "1" {
		reqOnly = true
	}
	return status, reqOnly
}

func buildAVQuarantineViews(r *http.Request, recs []directory.QuarantineRecord) []avQuarantineView {
	c, lang := requestClock(r), requestLang(r)
	views := make([]avQuarantineView, 0, len(recs))
	for _, rec := range recs {
		var exp stamp
		if rec.ExpiresAt > 0 {
			exp = c.unix(rec.ExpiresAt)
		}
		views = append(views, avQuarantineView{
			ID:                   rec.ID,
			When:                 c.unix(rec.CreatedAt),
			Expires:              exp,
			Direction:            rec.Direction,
			From:                 rec.MailFrom,
			Recipients:           strings.Join(rec.Recipients, ", "),
			Subject:              rec.Subject,
			Virus:                rec.VirusName,
			InfectedFile:         rec.InfectedFile,
			Size:                 sizeMsg(rec.SizeBytes, lang),
			Status:               rec.Status,
			ReleaseRequestStatus: rec.ReleaseRequestStatus,
			ReleaseRequestedBy:   rec.ReleaseRequestedBy,
			ReleaseRequestReason: rec.ReleaseRequestReason,
			DecidedBy:            rec.DecidedBy,
			DecisionReason:       rec.DecisionReason,
		})
	}
	return views
}

func (s *Server) handleUIInspectAVQuarantine(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid quarantine id", http.StatusBadRequest)
		return
	}
	rec, found, err := s.dir.GetQuarantine(id)
	if err != nil {
		s.fail(w, "could not read quarantine record", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "quarantine item not found", http.StatusNotFound)
		return
	}
	var preview quarantine.Preview
	var prevErr string
	if s.avExec == nil {
		prevErr = "quarantine preview unavailable"
	} else {
		p, pErr := s.avExec.Preview(id)
		if pErr != nil {
			prevErr = pErr.Error()
		} else {
			preview = p
		}
	}
	s.auditSettingChangeReq(r, cl.Login, "av_quarantine_inspect", logging.Fields{
		"quarantine_id": id, "domain_id": rec.DomainID, "virus": rec.VirusName,
	})
	s.render(w, r, "avquarantine-inspect", map[string]any{
		"Record":  rec,
		"Preview": preview,
		"Error":   prevErr,
	})
}

func (s *Server) handleUIDownloadAVQuarantine(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid quarantine id", http.StatusBadRequest)
		return
	}
	s.serveAVQuarantineDownload(w, r, cl, id)
}

func (s *Server) handleUIReleaseAVQuarantine(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderAVQuarantinePage(w, r, cl, true, nil, warnNotice("avQuarantine.releaseFailed"))
		return
	}
	if s.avExec == nil {
		s.renderAVQuarantinePage(w, r, cl, true, nil, warnNotice("avQuarantine.releaseFailed"))
		return
	}
	recipients := splitRecipientInput(r.PostFormValue("recipients"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	rec, targets, relErr := s.avExec.Release(id, recipients, cl.Login, reason)
	notice := okNotice("avQuarantine.released")
	if relErr != nil {
		notice = warnNotice("avQuarantine.releaseFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "av_quarantine_release", logging.Fields{
			"quarantine_id": id, "domain_id": rec.DomainID, "recipients": strings.Join(targets, ","), "reason": reason,
		})
	}
	s.renderAVQuarantinePage(w, r, cl, true, nil, notice)
}

func (s *Server) handleUIDenyAVQuarantineRequest(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderAVQuarantinePage(w, r, cl, true, nil, warnNotice("avQuarantine.denyFailed"))
		return
	}
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	won, dErr := s.dir.DenyAVQuarantineReleaseRequest(id, cl.Login, reason, time.Now().Unix())
	notice := okNotice("avQuarantine.denied")
	if dErr != nil || !won {
		notice = warnNotice("avQuarantine.denyFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "av_quarantine_request_deny", logging.Fields{
			"quarantine_id": id, "reason": reason,
		})
	}
	s.renderAVQuarantinePage(w, r, cl, true, nil, notice)
}

func (s *Server) handleUIDeleteAVQuarantine(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderAVQuarantinePage(w, r, cl, true, nil, warnNotice("avQuarantine.deleteFailed"))
		return
	}
	rec, found, gErr := s.dir.GetQuarantine(id)
	notice := okNotice("avQuarantine.deleted")
	if gErr != nil || !found {
		notice = warnNotice("avQuarantine.deleteFailed")
	} else if dErr := s.dir.DeleteQuarantine(id); dErr != nil {
		notice = warnNotice("avQuarantine.deleteFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "av_quarantine_delete", logging.Fields{
			"quarantine_id": id, "domain_id": rec.DomainID, "virus": rec.VirusName,
		})
	}
	s.renderAVQuarantinePage(w, r, cl, true, nil, notice)
}

func (s *Server) handleUISaveAVQuarantineSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	days, dErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("retain_days")))
	cfg := directory.AVQuarantineSettings{
		RetainDays:               days,
		UserAVPolicy:             strings.TrimSpace(r.PostFormValue("user_av_policy")),
		PhishingReportingMailbox: strings.TrimSpace(r.PostFormValue("phishing_reporting_mailbox")),
		PhishingARFEnabled:       r.PostFormValue("phishing_arf_enabled") == "on",
	}
	notice := okNotice("avQuarantine.settingsSaved")
	if dErr != nil {
		notice = warnNotice("avQuarantine.settingsFailed")
	} else if sErr := s.dir.SetAVQuarantineSettings(cfg); sErr != nil {
		notice = warnNotice("avQuarantine.settingsFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "av_quarantine_settings", logging.Fields{
			"retain_days": cfg.RetainDays, "user_av_policy": cfg.UserAVPolicy,
			"reporting_mailbox": cfg.PhishingReportingMailbox, "arf_enabled": cfg.PhishingARFEnabled,
		})
	}
	s.renderAVQuarantinePage(w, r, cl, true, nil, notice)
}

func splitRecipientInput(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' '
	})
	var out []string
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// handleUISaveDomainAVScan stores a domain's antivirus inbound/outbound scan
// toggles and end-user AV portal policy from the domain-detail form.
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
		userPolicy := strings.TrimSpace(r.PostFormValue("av_user_policy"))
		if !directory.ValidAVUserPolicy(userPolicy, true) {
			data["Error"] = "domainDetail.avFailed"
			break
		}
		if err := s.dir.SetDomainAVScan(dd.Name, inbound, outbound); err != nil {
			data["Error"] = s.notice("domainDetail.avFailed", err)
			break
		}
		if err := s.dir.SetDomainAVUserPolicy(dd.Name, userPolicy); err != nil {
			data["Error"] = s.notice("domainDetail.avFailed", err)
			break
		}
		data["Saved"] = true
		s.auditSettingChangeReq(r, cl.Login, "av_scan", logging.Fields{
			"domain": dd.Name, "domain_id": dd.ID,
			"old_inbound": auditOld(oldIn, oldErr), "new_inbound": inbound,
			"old_outbound": auditOld(oldOut, oldErr), "new_outbound": outbound,
			"av_user_policy": userPolicy,
		})
	}
	s.render(w, r, "user-status", data)
}

// domainIDList flattens a scopedReadDomains id set into a slice for ListQuarantine.
func domainIDList(ids map[int64]bool) []int64 {
	out := make([]int64, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	return out
}

func formatDownloadHeaders(w http.ResponseWriter, contentType, filename string, raw []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- quarantine attachment download served with attachment disposition and nosniff
	if _, err := w.Write(raw); err != nil {
		return
	}
}
