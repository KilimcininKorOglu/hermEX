package admin

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

type zapJobRow struct {
	ID              int64
	Started         stamp
	TriggerType     string
	Action          string
	DryRun          bool
	ScopeLabel      string
	Status          string
	RequestedBy     string
	MailboxesScan   int
	MessagesScan    int
	MessagesMatched int
	MessagesPurged  int
	MessagesFailed  int
	RolledBackCount int
}

type zapItemRow struct {
	ID             int64
	Mailbox        string
	OrigFolderPath string
	Sender         string
	Subject        string
	MatchReason    string
	ActionTaken    string
	QuarantineID   int64
	Status         string
	Processed      stamp
}

type zapPrefill struct {
	ReportID      int64
	MessageIDs    string
	Senders       string
	AttachmentSHA string
	ScopeDomainID int64
	Reason        string
}

func (s *Server) handleUIZAPPage(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	data, allowed, err := s.buildZAPPageData(r, cl, "", "")
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "zap.html", data)
}

func (s *Server) buildZAPPageData(r *http.Request, cl claims, noticeKey, errKey string) (map[string]any, bool, error) {
	all, domIDs, orgIDs, allowed, err := s.callerZAPReadScope(cl.UserID)
	if err != nil || !allowed {
		return nil, allowed, err
	}
	store, ok := s.zapStore()
	if !ok {
		return map[string]any{"Nav": "zap", "Error": "zapUi.unsupported"}, true, nil
	}
	jobs, lErr := store.ListZAPJobs(directory.ZAPJobFilter{AllScopes: all, DomainIDs: domIDs, OrgIDs: orgIDs, Limit: 100})
	if lErr != nil {
		return nil, true, lErr
	}
	st, sErr := store.GetZAPSettings()
	if sErr != nil {
		return nil, true, sErr
	}
	canOperate, domains, wErr := s.zapWriteUIState(cl.UserID)
	if wErr != nil {
		return nil, true, wErr
	}
	return map[string]any{
		"Nav": "zap", "CSRF": csrfCookieValue(r),
		"System": s.isSystemAdmin(cl.UserID), "CanOperate": canOperate,
		"CanAll": s.canOperateAllZAP(cl.UserID), "Domains": domains,
		"Rows": toZAPJobRows(jobs, requestClock(r)), "Settings": st,
		"Prefill": s.zapPrefillFromQuery(r), "Notice": noticeKey, "Error": errKey,
	}, true, nil
}

func (s *Server) zapWriteUIState(userID int64) (bool, []directory.DomainInfo, error) {
	wAll, wDomIDs, wOrgIDs, canWrite, wErr := s.callerZAPWriteScope(userID)
	if wErr != nil {
		return false, nil, wErr
	}
	domains, dErr := s.zapSelectableDomains(userID, wDomIDs)
	if dErr != nil {
		return false, nil, dErr
	}
	return canWrite && (wAll || len(wDomIDs) > 0 || len(wOrgIDs) > 0), domains, nil
}

func (s *Server) zapSelectableDomains(userID int64, writeDomIDs []int64) ([]directory.DomainInfo, error) {
	all, err := s.dir.ListDomains()
	if err != nil {
		return nil, err
	}
	if s.canOperateAllZAP(userID) {
		return all, nil
	}
	var out []directory.DomainInfo
	for i := range all {
		if slices.Contains(writeDomIDs, all[i].ID) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

func (s *Server) zapPrefillFromQuery(r *http.Request) zapPrefill {
	raw := strings.TrimSpace(r.URL.Query().Get("from_report"))
	if raw == "" {
		return zapPrefill{}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return zapPrefill{}
	}
	rep, found, gErr := s.dir.GetPhishingReport(id)
	if gErr != nil || !found {
		return zapPrefill{}
	}
	req := s.buildZAPReqFromPhishingReport(rep, directory.ZAPActionQuarantine, directory.ZAPScopeDomain)
	return zapPrefill{
		ReportID:      rep.ID,
		MessageIDs:    strings.Join(req.MessageIDs, "\n"),
		Senders:       strings.Join(req.Senders, "\n"),
		AttachmentSHA: strings.Join(req.AttachmentSHA, "\n"),
		ScopeDomainID: rep.DomainID,
		Reason:        req.Reason,
	}
}

func toZAPJobRows(jobs []directory.ZAPJob, c clock) []zapJobRow {
	out := make([]zapJobRow, len(jobs))
	for i := range jobs {
		j := jobs[i]
		scope := j.ScopeType
		if j.ScopeDomainID > 0 {
			scope += "#" + strconv.FormatInt(j.ScopeDomainID, 10)
		} else if j.ScopeOrgID > 0 {
			scope += "#" + strconv.FormatInt(j.ScopeOrgID, 10)
		} else if j.ScopeMailbox != "" {
			scope += ":" + j.ScopeMailbox
		}
		out[i] = zapJobRow{
			ID: j.ID, Started: c.unix(j.StartedAt), TriggerType: j.TriggerType,
			Action: j.Action, DryRun: j.DryRun, ScopeLabel: scope, Status: j.Status,
			RequestedBy: j.RequestedBy, MailboxesScan: j.MailboxesScan,
			MessagesScan: j.MessagesScan, MessagesMatched: j.MessagesMatched,
			MessagesPurged: j.MessagesPurged, MessagesFailed: j.MessagesFailed,
			RolledBackCount: j.RolledBackCount,
		}
	}
	return out
}

func (s *Server) handleUIZAPDetail(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Redirect(w, r, "/admin/ui/login", http.StatusSeeOther)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid job id", http.StatusBadRequest)
		return
	}
	job, items, canOperate, status, lErr := s.loadZAPJobDetail(cl.UserID, id)
	if lErr != nil {
		if status >= http.StatusInternalServerError {
			s.fail(w, "server error", lErr, status)
			return
		}
		http.Error(w, lErr.Error(), status)
		return
	}
	c := requestClock(r)
	s.render(w, r, "zap_detail.html", map[string]any{
		"Nav": "zap", "CSRF": csrfCookieValue(r),
		"Job": job, "Started": c.unix(job.StartedAt),
		"CanOperate": canOperate, "Items": toZAPItemRows(items, c),
	})
}

func (s *Server) loadZAPJobDetail(userID, id int64) (directory.ZAPJob, []directory.ZAPJobItem, bool, int, error) {
	store, ok := s.zapStore()
	if !ok {
		return directory.ZAPJob{}, nil, false, http.StatusNotImplemented, errors.New("ZAP unsupported")
	}
	all, domIDs, orgIDs, allowed, sErr := s.callerZAPReadScope(userID)
	if sErr != nil {
		return directory.ZAPJob{}, nil, false, http.StatusInternalServerError, sErr
	}
	if !allowed {
		return directory.ZAPJob{}, nil, false, http.StatusForbidden, errors.New("forbidden: insufficient privileges")
	}
	job, found, gErr := store.GetZAPJob(id)
	if gErr != nil {
		return directory.ZAPJob{}, nil, false, http.StatusInternalServerError, gErr
	}
	if !found {
		return directory.ZAPJob{}, nil, false, http.StatusNotFound, errors.New("ZAP job not found")
	}
	if !zapJobInScope(all, domIDs, orgIDs, job) {
		return directory.ZAPJob{}, nil, false, http.StatusForbidden, errors.New("forbidden: ZAP job outside your scope")
	}
	items, iErr := store.ListZAPJobItems(id)
	if iErr != nil {
		return directory.ZAPJob{}, nil, false, http.StatusInternalServerError, iErr
	}
	wAll, wDomIDs, wOrgIDs, wAllowed, wErr := s.callerZAPWriteScope(userID)
	if wErr != nil {
		return directory.ZAPJob{}, nil, false, http.StatusInternalServerError, wErr
	}
	return job, items, wAllowed && zapJobInScope(wAll, wDomIDs, wOrgIDs, job), http.StatusOK, nil
}

func toZAPItemRows(items []directory.ZAPJobItem, c clock) []zapItemRow {
	out := make([]zapItemRow, len(items))
	for i := range items {
		it := items[i]
		out[i] = zapItemRow{
			ID: it.ID, Mailbox: it.Mailbox, OrigFolderPath: it.OrigFolderPath,
			Sender: it.Sender, Subject: it.Subject, MatchReason: it.MatchReason,
			ActionTaken: it.ActionTaken, QuarantineID: it.QuarantineID,
			Status: it.Status, Processed: c.unix(it.ProcessedAt),
		}
	}
	return out
}

func splitLinesOrCommas(raw string) []string {
	var out []string
	repl := strings.NewReplacer(",", "\n", ";", "\n")
	for line := range strings.SplitSeq(repl.Replace(raw), "\n") {
		if v := strings.TrimSpace(line); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleUIRunZAP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	req := parseUIZAPRunForm(r)
	allowed, err := s.authorizeZAPTarget(cl.UserID, &req)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	job, items, runErr := s.executeZAPReq(r.Context(), cl.Login, directory.ZAPTriggerManual, req)
	if runErr != nil {
		s.renderZAPPageResult(w, r, cl, "", "zapUi.runFailed")
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_job.run",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(job.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"action": job.Action, "dry_run": job.DryRun, "items": len(items)}),
	})
	http.Redirect(w, r, "/admin/ui/zap/"+strconv.FormatInt(job.ID, 10), http.StatusSeeOther)
}

func parseUIZAPRunForm(r *http.Request) runZAPJobReq {
	domID, domErr := strconv.ParseInt(strings.TrimSpace(r.FormValue("scope_domain_id")), 10, 64)
	if domErr != nil {
		domID = 0
	}
	lookback, lbErr := strconv.Atoi(strings.TrimSpace(r.FormValue("lookback_hours")))
	if lbErr != nil || lookback < 0 {
		lookback = 0
	}
	repID, repErr := strconv.ParseInt(strings.TrimSpace(r.FormValue("source_report_id")), 10, 64)
	if repErr != nil {
		repID = 0
	}
	return runZAPJobReq{
		Action:         strings.TrimSpace(r.FormValue("action")),
		DryRun:         r.FormValue("dry_run") == "1" || r.FormValue("dry_run") == "on",
		ScopeType:      strings.TrimSpace(r.FormValue("scope_type")),
		ScopeDomainID:  domID,
		ScopeMailbox:   strings.TrimSpace(r.FormValue("scope_mailbox")),
		MessageIDs:     splitLinesOrCommas(r.FormValue("message_ids")),
		Senders:        splitLinesOrCommas(r.FormValue("senders")),
		URLs:           splitLinesOrCommas(r.FormValue("urls")),
		AttachmentSHA:  splitLinesOrCommas(r.FormValue("attachment_sha256")),
		MessageSHA256:  splitLinesOrCommas(r.FormValue("message_sha256")),
		UseClamAV:      r.FormValue("use_clamav") == "1" || r.FormValue("use_clamav") == "on",
		LookbackHours:  lookback,
		IncludeDeleted: r.FormValue("include_deleted") == "1" || r.FormValue("include_deleted") == "on",
		Reason:         strings.TrimSpace(r.FormValue("reason")),
		SourceReportID: repID,
	}
}

func (s *Server) handleUIRollbackZAP(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiActionAuth(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid job id", http.StatusBadRequest)
		return
	}
	store, ok := s.zapStore()
	if !ok || s.zapMgr == nil {
		http.Error(w, "ZAP unavailable", http.StatusNotImplemented)
		return
	}
	job, status, aErr := s.authorizeExistingZAPJobWrite(cl.UserID, store, id)
	if aErr != nil {
		http.Error(w, aErr.Error(), status)
		return
	}
	itemID := parseNonNegInt64(r.FormValue("item_id"))
	updated, restored, rbErr := s.zapMgr.RollbackJob(r.Context(), job.ID, itemID, cl.Login)
	if rbErr != nil && restored == 0 {
		s.fail(w, "rollback failed", rbErr, http.StatusInternalServerError)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_job.rollback",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(updated.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"item_id": itemID, "restored": restored}),
	})
	http.Redirect(w, r, "/admin/ui/zap/"+strconv.FormatInt(updated.ID, 10), http.StatusSeeOther)
}

func (s *Server) uiActionAuth(w http.ResponseWriter, r *http.Request) (claims, bool) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return claims{}, false
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return claims{}, false
	}
	return cl, true
}

func parseNonNegInt64(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func (s *Server) handleUISaveZAPSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiActionAuth(w, r)
	if !ok {
		return
	}
	if !s.isSystemAdmin(cl.UserID) {
		http.Error(w, "forbidden: system admin required", http.StatusForbidden)
		return
	}
	store, ok := s.zapStore()
	if !ok {
		s.renderZAPPageResult(w, r, cl, "", "zapUi.unsupported")
		return
	}
	in, pErr := parseUIZAPSettingsForm(r)
	if pErr != nil {
		s.renderZAPPageResult(w, r, cl, "", "zapUi.invalidSettings")
		return
	}
	if err := store.SetZAPSettings(in); err != nil {
		key := "zapUi.settingsFailed"
		if errors.Is(err, directory.ErrInvalidZAPSettings) {
			key = "zapUi.invalidSettings"
		}
		s.renderZAPPageResult(w, r, cl, "", key)
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "settings",
		Action:      "zap_settings.update",
		TargetType:  "zap_settings",
		Target:      "global",
		DetailsJSON: encodeSanitizedDetails(map[string]any{"enabled": in.Enabled, "auto_clamav": in.AutoClamAVEnabled, "default_action": in.DefaultAction, "lookback_hours": in.LookbackHours}),
	})
	s.renderZAPPageResult(w, r, cl, "zapUi.settingsSaved", "")
}

func parseUIZAPSettingsForm(r *http.Request) (directory.ZAPSettings, error) {
	hours, hErr := strconv.Atoi(strings.TrimSpace(r.FormValue("lookback_hours")))
	if hErr != nil {
		return directory.ZAPSettings{}, hErr
	}
	poll, pErr := strconv.Atoi(strings.TrimSpace(r.FormValue("poll_interval_seconds")))
	if pErr != nil {
		return directory.ZAPSettings{}, pErr
	}
	return directory.ZAPSettings{
		Enabled:             isCheckedFormVal(r.FormValue("enabled")),
		AutoClamAVEnabled:   isCheckedFormVal(r.FormValue("auto_clamav_enabled")),
		DefaultAction:       strings.TrimSpace(r.FormValue("default_action")),
		LookbackHours:       hours,
		PollIntervalSeconds: poll,
	}, nil
}

func isCheckedFormVal(v string) bool {
	return v == "1" || v == "on"
}

func (s *Server) handleUITriggerZAPClamAVScan(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !validCSRF(r) {
		http.Error(w, "missing or invalid CSRF token", http.StatusForbidden)
		return
	}
	if !s.canOperateAllZAP(cl.UserID) {
		http.Error(w, "forbidden: system admin or quarantine operator required", http.StatusForbidden)
		return
	}
	if s.zapMgr == nil {
		s.renderZAPPageResult(w, r, cl, "", "zapUi.unsupported")
		return
	}
	hours, hErr := strconv.Atoi(strings.TrimSpace(r.FormValue("lookback_hours")))
	if hErr != nil || hours < 0 {
		hours = 0
	}
	dryRun := r.FormValue("dry_run") == "1" || r.FormValue("dry_run") == "on"
	job, items, err := s.zapMgr.TriggerClamAVScan(r.Context(), cl.Login, hours, dryRun)
	if err != nil {
		s.renderZAPPageResult(w, r, cl, "", "zapUi.runFailed")
		return
	}
	s.recordAudit(r, directory.AuditEvent{
		Category:    "security",
		Action:      "zap_clamav.scan",
		TargetType:  "zap_job",
		Target:      strconv.FormatInt(job.ID, 10),
		DetailsJSON: encodeSanitizedDetails(map[string]any{"items": len(items), "dry_run": dryRun}),
	})
	http.Redirect(w, r, "/admin/ui/zap/"+strconv.FormatInt(job.ID, 10), http.StatusSeeOther)
}

func (s *Server) renderZAPPageResult(w http.ResponseWriter, r *http.Request, cl claims, noticeKey, errKey string) {
	data, allowed, err := s.buildZAPPageData(r, cl, noticeKey, errKey)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	s.render(w, r, "zap.html", data)
}
