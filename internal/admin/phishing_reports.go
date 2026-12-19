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

type phishingReportView struct {
	ID           int64
	When         stamp
	ReportType   string
	Reporter     string
	MailFrom     string
	Subject      string
	SHA256       string
	Status       string
	ARFSent      bool
	ARFTarget    string
	Comment      string
	DecidedBy    string
	DecisionNote string
}

func (s *Server) handleListPhishingReportsREST(w http.ResponseWriter, r *http.Request) {
	all, ids, allowed, err := s.callerQuarantineReadScope(claimsOf(r).UserID)
	if err != nil {
		s.fail(w, "could not resolve report scope", err, http.StatusInternalServerError)
		return
	}
	if !allowed {
		http.Error(w, "forbidden: insufficient privileges", http.StatusForbidden)
		return
	}
	rows, err := s.dir.ListPhishingReports(directory.PhishingReportFilter{
		DomainIDs: ids,
		All:       all,
		Status:    strings.TrimSpace(r.URL.Query().Get("status")),
		Type:      strings.TrimSpace(r.URL.Query().Get("type")),
		Limit:     parsePositiveLimit(r.URL.Query().Get("limit"), 200),
	})
	if err != nil {
		s.fail(w, "could not list phishing reports", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, ensureSlice(rows))
}

func (s *Server) handleInspectPhishingReportREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "report id")
	if !ok {
		return
	}
	rep, found, err := s.dir.GetPhishingReport(id)
	if err != nil {
		s.fail(w, "could not load report", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	raw, hasRaw, err := s.dir.GetPhishingReportRaw(id)
	if err != nil {
		s.fail(w, "could not load report payload", err, http.StatusInternalServerError)
		return
	}
	var preview quarantine.Preview
	if hasRaw {
		preview = quarantine.InspectRaw(raw)
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "phishing_report_inspect", logging.Fields{
		"report_id": id, "domain_id": rep.DomainID, "reporter": rep.Reporter,
	})
	writeJSON(w, map[string]any{"report": rep, "preview": preview, "has_raw": hasRaw})
}

func (s *Server) handleDownloadPhishingReportREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "report id")
	if !ok {
		return
	}
	s.servePhishingDownload(w, r, claimsOf(r), id)
}

func (s *Server) servePhishingDownload(w http.ResponseWriter, r *http.Request, cl claims, id int64) {
	rep, found, err := s.dir.GetPhishingReport(id)
	if err != nil {
		s.fail(w, "could not load report", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	raw, hasRaw, err := s.dir.GetPhishingReportRaw(id)
	if err != nil {
		s.fail(w, "could not load report payload", err, http.StatusInternalServerError)
		return
	}
	if !hasRaw {
		http.Error(w, "report payload not stored", http.StatusNotFound)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "zip"
	}
	if format == "eml" {
		s.auditSettingChangeReq(r, cl.Login, "phishing_report_download", logging.Fields{
			"report_id": id, "domain_id": rep.DomainID, "format": "eml",
		})
		formatDownloadHeaders(w, "application/octet-stream", fmt.Sprintf("phishing-report-%d.eml", id), raw)
		return
	}
	if format != "zip" {
		http.Error(w, "format must be zip or eml", http.StatusBadRequest)
		return
	}
	zipBytes, err := quarantine.BuildEncryptedZip(fmt.Sprintf("phishing-report-%d.eml", id), raw, r.URL.Query().Get("password"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.auditSettingChangeReq(r, cl.Login, "phishing_report_download", logging.Fields{
		"report_id": id, "domain_id": rep.DomainID, "format": "zip",
	})
	formatDownloadHeaders(w, "application/zip", fmt.Sprintf("phishing-report-%d.zip", id), zipBytes)
}

type phishingDecisionReq struct {
	Status       string `json:"status"`
	Note         string `json:"note"`
	BlockSender  bool   `json:"block_sender"`
	RetrainBayes bool   `json:"retrain_bayes"`
	TriggerZAP   bool   `json:"trigger_zap"`
	ZAPAction    string `json:"zap_action"`
	ZAPScope     string `json:"zap_scope"`
}

func (s *Server) handleDecidePhishingReportREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "report id")
	if !ok {
		return
	}
	var req phishingDecisionReq
	if !readJSON(w, r, &req) {
		return
	}
	if req.TriggerZAP && s.zapMgr == nil {
		http.Error(w, "ZAP engine unavailable", http.StatusNotImplemented)
		return
	}
	cl := claimsOf(r)
	rep, found, status, err := s.applyPhishingDecision(r, cl.Login, id, req)
	if err != nil {
		if status >= http.StatusInternalServerError {
			s.fail(w, "could not save report triage", err, status)
			return
		}
		http.Error(w, err.Error(), status)
		return
	}
	if !found {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	if !req.TriggerZAP {
		writeJSON(w, rep)
		return
	}
	zapJobID, zapItems, zapErr := s.triggerZAPFromPhishingReport(r.Context(), cl.Login, rep, req.ZAPAction, req.ZAPScope)
	if zapErr != nil {
		s.fail(w, "ZAP trigger failed", zapErr, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"id":         rep.ID,
		"status":     rep.Status,
		"report":     rep,
		"zap_job_id": zapJobID,
		"zap_items":  zapItems,
	})
}

func (s *Server) applyPhishingDecision(r *http.Request, actor string, id int64, req phishingDecisionReq) (directory.PhishingReport, bool, int, error) {
	rep, found, err := s.dir.GetPhishingReport(id)
	if err != nil {
		return directory.PhishingReport{}, false, http.StatusInternalServerError, err
	}
	if !found {
		return directory.PhishingReport{}, false, http.StatusNotFound, nil
	}
	targetStatus := strings.TrimSpace(req.Status)
	won, err := s.dir.DecidePhishingReport(id, targetStatus, actor, strings.TrimSpace(req.Note), time.Now().Unix())
	if err != nil {
		return directory.PhishingReport{}, true, http.StatusBadRequest, err
	}
	if !won {
		return directory.PhishingReport{}, false, http.StatusNotFound, nil
	}
	blocked := s.maybeBlockReportedSender(rep, req.BlockSender)
	retrainTask := s.maybeEnqueueBayesOnTriage(actor, req.RetrainBayes)
	s.auditSettingChangeReq(r, actor, "phishing_report_decide", logging.Fields{
		"report_id": id, "domain_id": rep.DomainID, "status": targetStatus,
		"block_sender": blocked, "retrain_task": retrainTask,
	})
	updated, foundUpdated, err := s.dir.GetPhishingReport(id)
	if err != nil {
		return directory.PhishingReport{}, true, http.StatusInternalServerError, err
	}
	return updated, foundUpdated, http.StatusOK, nil
}

func (s *Server) maybeBlockReportedSender(rep directory.PhishingReport, block bool) string {
	sender := strings.ToLower(strings.TrimSpace(rep.MailFrom))
	if !block || sender == "" || directory.ValidateAccessPattern(sender) != nil {
		return ""
	}
	if err := s.dir.SetSenderRule(sender, directory.SenderBlock); err != nil {
		return ""
	}
	return sender
}

func (s *Server) maybeEnqueueBayesOnTriage(actor string, retrain bool) int64 {
	if !retrain {
		return 0
	}
	id, err := s.dir.CreateTask("bayes-retrain", "", actor)
	if err != nil {
		return 0
	}
	return id
}

func (s *Server) handleDeletePhishingReportREST(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePathInt64(w, r, "id", "report id")
	if !ok {
		return
	}
	rep, found, err := s.dir.GetPhishingReport(id)
	if err != nil {
		s.fail(w, "could not load report", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	okDel, err := s.dir.DeletePhishingReport(id)
	if err != nil || !okDel {
		s.fail(w, "could not delete report", err, http.StatusInternalServerError)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "phishing_report_delete", logging.Fields{
		"report_id": id, "domain_id": rep.DomainID, "reporter": rep.Reporter,
	})
	writeJSON(w, map[string]any{"deleted": id})
}

func (s *Server) handleUIPhishingReports(w http.ResponseWriter, r *http.Request) {
	cl, all, ids, ok := s.uiQuarantinePage(w, r)
	if !ok {
		return
	}
	s.renderPhishingReportsPage(w, r, cl, all, ids, panelNotice{})
}

func (s *Server) renderPhishingReportsPage(w http.ResponseWriter, r *http.Request, cl claims, all bool, ids []int64, notice panelNotice) {
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	typeFilter := strings.TrimSpace(r.URL.Query().Get("type"))
	rows, err := s.dir.ListPhishingReports(directory.PhishingReportFilter{
		DomainIDs: ids,
		All:       all,
		Status:    statusFilter,
		Type:      typeFilter,
		Limit:     200,
	})
	errMsg := ""
	if err != nil {
		errMsg = s.notice("phishingReports.unread", err)
	}
	s.render(w, r, "phishing_reports.html", map[string]any{
		"Nav":          "phishingreports",
		"Items":        buildPhishingReportViews(r, rows),
		"StatusFilter": statusFilter,
		"TypeFilter":   typeFilter,
		"CanOperate":   s.canOperateQuarantine(cl.UserID),
		"CSRF":         csrfCookieValue(r),
		"Notice":       notice,
		"Error":        errMsg,
	})
}

func buildPhishingReportViews(r *http.Request, rows []directory.PhishingReport) []phishingReportView {
	c := requestClock(r)
	views := make([]phishingReportView, 0, len(rows))
	for _, rep := range rows {
		views = append(views, phishingReportView{
			ID:           rep.ID,
			When:         c.unix(rep.CreatedAt),
			ReportType:   rep.ReportType,
			Reporter:     rep.Reporter,
			MailFrom:     rep.MailFrom,
			Subject:      rep.Subject,
			SHA256:       rep.SHA256,
			Status:       rep.Status,
			ARFSent:      rep.ARFSent,
			ARFTarget:    rep.ARFTarget,
			Comment:      rep.Comment,
			DecidedBy:    rep.DecidedBy,
			DecisionNote: rep.DecisionNote,
		})
	}
	return views
}

func (s *Server) handleUIInspectPhishingReport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid report id", http.StatusBadRequest)
		return
	}
	rep, found, err := s.dir.GetPhishingReport(id)
	if err != nil {
		s.fail(w, "could not load report", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	raw, hasRaw, rErr := s.dir.GetPhishingReportRaw(id)
	var preview quarantine.Preview
	errStr := ""
	if rErr != nil {
		errStr = rErr.Error()
	} else if hasRaw {
		preview = quarantine.InspectRaw(raw)
	}
	s.auditSettingChangeReq(r, cl.Login, "phishing_report_inspect", logging.Fields{
		"report_id": id, "domain_id": rep.DomainID, "reporter": rep.Reporter,
	})
	s.render(w, r, "phishing-inspect", map[string]any{
		"Report":  rep,
		"Preview": preview,
		"HasRaw":  hasRaw,
		"Error":   errStr,
	})
}

func (s *Server) handleUIDownloadPhishingReport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid report id", http.StatusBadRequest)
		return
	}
	s.servePhishingDownload(w, r, cl, id)
}

func (s *Server) handleUIDecidePhishingReport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderPhishingReportsPage(w, r, cl, true, nil, warnNotice("phishingReports.decideFailed"))
		return
	}
	req := parseUIDecidePhishingForm(r)
	rep, found, status, decErr := s.applyPhishingDecision(r, cl.Login, id, req)
	if decErr != nil || !found || status >= http.StatusBadRequest || rep.ID == 0 {
		s.renderPhishingReportsPage(w, r, cl, true, nil, warnNotice("phishingReports.decideFailed"))
		return
	}
	if req.TriggerZAP {
		zapJobID, zapItems, zapErr := s.triggerZAPFromPhishingReport(r.Context(), cl.Login, rep, req.ZAPAction, req.ZAPScope)
		if zapErr != nil {
			s.renderPhishingReportsPage(w, r, cl, true, nil, warnNotice("phishingReports.decideFailed"))
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/admin/ui/zap/%d?items=%d", zapJobID, zapItems), http.StatusSeeOther)
		return
	}
	s.renderPhishingReportsPage(w, r, cl, true, nil, okNotice("phishingReports.decided"))
}

func parseUIDecidePhishingForm(r *http.Request) phishingDecisionReq {
	trig := r.PostFormValue("trigger_zap")
	return phishingDecisionReq{
		Status:       strings.TrimSpace(r.PostFormValue("status")),
		Note:         strings.TrimSpace(r.PostFormValue("note")),
		BlockSender:  r.PostFormValue("block_sender") == "on",
		RetrainBayes: r.PostFormValue("retrain_bayes") == "on",
		TriggerZAP:   trig == "on" || trig == "1",
		ZAPAction:    strings.TrimSpace(r.PostFormValue("zap_action")),
		ZAPScope:     strings.TrimSpace(r.PostFormValue("zap_scope")),
	}
}

func (s *Server) handleUIDeletePhishingReport(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canOperateQuarantine, w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderPhishingReportsPage(w, r, cl, true, nil, warnNotice("phishingReports.deleteFailed"))
		return
	}
	rep, found, err := s.dir.GetPhishingReport(id)
	notice := okNotice("phishingReports.deleted")
	if err != nil || !found {
		notice = warnNotice("phishingReports.deleteFailed")
	} else if okDel, dErr := s.dir.DeletePhishingReport(id); dErr != nil || !okDel {
		notice = warnNotice("phishingReports.deleteFailed")
	} else {
		s.auditSettingChangeReq(r, cl.Login, "phishing_report_delete", logging.Fields{
			"report_id": id, "domain_id": rep.DomainID, "reporter": rep.Reporter,
		})
	}
	s.renderPhishingReportsPage(w, r, cl, true, nil, notice)
}
