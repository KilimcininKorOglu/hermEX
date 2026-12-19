package webmailapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mime"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/recurring"
)

const (
	recurringPollInterval  = 5 * time.Second
	recurringMaintInterval = 60 * time.Second
	recurringStaleSec      = 300
	recurringPruneSec      = 90 * 24 * 3600
	recurringPreviewCount  = 5
)

type recurringMailStore interface {
	GetRecurringMailSettings() (directory.RecurringMailSettings, bool, error)
	CreateRecurringMailRule(directory.RecurringMailRule) (directory.RecurringMailRule, error)
	UpdateRecurringMailRule(directory.RecurringMailRule) (directory.RecurringMailRule, error)
	DeleteRecurringMailRule(id, userEmail string) error
	SetRecurringMailRuleStatus(id, userEmail, status string, nextRunAt, nextTriggerAt int64) (directory.RecurringMailRule, error)
	GetRecurringMailRuleForUser(id, userEmail string) (directory.RecurringMailRule, bool, error)
	ListRecurringMailRulesForUser(userEmail string, limit int) ([]directory.RecurringMailRule, error)
	CountRecurringMailRulesForUser(userEmail string) (int, error)
	ClaimDueRecurringMailRule(workerID string, nowUnix, staleBefore int64) (directory.RecurringMailRule, bool, error)
	RecordRecurringMailRunAndAdvance(directory.RecurringMailRun, directory.RecurringAdvanceUpdate) (directory.RecurringMailRun, error)
	ListRecurringMailRunsForUser(userEmail, ruleID, status string, limit int) ([]directory.RecurringMailRun, error)
	GetRecurringMailRunForUser(id int64, userEmail string) (directory.RecurringMailRun, bool, error)
	TransitionRecurringMailRun(id int64, userEmail, expectedStatus, targetStatus, errMsg string, executedAt int64) (bool, error)
	ExpireAwaitingRecurringMailRuns(nowUnix int64) ([]directory.RecurringMailRun, error)
	PruneOldRecurringMailRuns(olderThanUnix int64) (int64, error)
}

func (s *Server) recurringDB() (recurringMailStore, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if db, ok := cands[i].(recurringMailStore); ok && db != nil {
			return db, true
		}
	}
	return nil, false
}

func effectiveRecurringSettings(store recurringMailStore) (directory.RecurringMailSettings, error) {
	st, found, err := store.GetRecurringMailSettings()
	if err != nil {
		return directory.RecurringMailSettings{}, err
	}
	if !found {
		return directory.DefaultRecurringMailSettings(), nil
	}
	return st, nil
}

type recurringRuleReq struct {
	Name                   string   `json:"name"`
	From                   string   `json:"from"`
	To                     []string `json:"to"`
	Cc                     []string `json:"cc"`
	Bcc                    []string `json:"bcc"`
	SubjectTemplate        string   `json:"subjectTemplate"`
	BodyTemplate           string   `json:"bodyTemplate"`
	IsHTML                 bool     `json:"isHtml"`
	SaveSentCopy           bool     `json:"saveSentCopy"`
	ScheduleKind           string   `json:"scheduleKind"`
	CronExpr               string   `json:"cronExpr"`
	Hour                   int      `json:"hour"`
	Minute                 int      `json:"minute"`
	Weekday                int      `json:"weekday"`
	MonthDay               int      `json:"monthDay"`
	Month                  int      `json:"month"`
	Timezone               string   `json:"timezone"`
	StartsAt               int64    `json:"startsAt"`
	EndsAt                 int64    `json:"endsAt"`
	MaxOccurrences         int      `json:"maxOccurrences"`
	RequireApproval        bool     `json:"requireApproval"`
	ApprovalLeadMinutes    int      `json:"approvalLeadMinutes"`
	ApprovalTimeoutMinutes int      `json:"approvalTimeoutMinutes"`
}

func (s *Server) handleRecurringMailSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusOK, directory.DefaultRecurringMailSettings())
		return
	}
	st, err := effectiveRecurringSettings(store)
	if err != nil {
		logError("recurring-settings-read", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load recurring mail settings"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRecurringMailPreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req recurringRuleReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	cronExpr, err := resolveRuleCron(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tz := normalizeTimezone(req.Timezone)
	times, err := recurring.NextOccurrences(cronExpr, tz, time.Now().UTC(), req.StartsAt, req.EndsAt, recurringPreviewCount)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	nextList := make([]string, 0, len(times))
	for _, t := range times {
		nextList = append(nextList, t.UTC().Format(time.RFC3339))
	}
	sampleTime := time.Now().UTC()
	if len(times) > 0 {
		sampleTime = times[0]
	}
	subj, body := recurring.RenderTemplate(req.SubjectTemplate, req.BodyTemplate, req.IsHTML, sampleTime, tz, 1)
	writeJSON(w, http.StatusOK, map[string]any{
		"cronExpr":        cronExpr,
		"timezone":        tz,
		"nextRuns":        nextList,
		"renderedSubject": subj,
		"renderedBody":    body,
	})
}

func resolveRuleCron(req recurringRuleReq) (string, error) {
	kind := strings.ToLower(strings.TrimSpace(req.ScheduleKind))
	if kind == "" {
		kind = recurring.KindWeekly
	}
	return recurring.BuildPresetCron(recurring.PresetInput{
		Kind: kind, Hour: req.Hour, Minute: req.Minute,
		Weekday: req.Weekday, MonthDay: req.MonthDay, Month: req.Month,
		CronExpr: req.CronExpr,
	})
}

func normalizeTimezone(raw string) string {
	tz := strings.TrimSpace(raw)
	if tz == "" {
		return "UTC"
	}
	return tz
}

func (s *Server) handleListRecurringMailRules(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"rules": []directory.RecurringMailRule{}})
		return
	}
	rules, err := store.ListRecurringMailRulesForUser(c.Email, 200)
	if err != nil {
		logError("recurring-rules-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load recurring rules"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleGetRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	rule, found, err := store.GetRecurringMailRuleForUser(r.PathValue("id"), c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read rule"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) handleCreateRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openRecurringWrite(w, r)
	if !ok {
		return
	}
	cnt, err := store.CountRecurringMailRulesForUser(c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not count rules"})
		return
	}
	if cnt >= st.MaxRulesPerUser {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "recurring rule limit reached"})
		return
	}
	var req recurringRuleReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	rule, ok := s.buildAndValidateRule(w, c, st, req, "", directory.RecurringRuleActive)
	if !ok {
		return
	}
	created, err := store.CreateRecurringMailRule(rule)
	if err != nil {
		logError("recurring-rule-create", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not create rule"})
		return
	}
	writeJSONStatus(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openRecurringWrite(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	existing, found, err := store.GetRecurringMailRuleForUser(id, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load rule"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	var req recurringRuleReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	rule, ok := s.buildAndValidateRule(w, c, st, req, existing.ID, existing.Status)
	if !ok {
		return
	}
	updated, err := store.UpdateRecurringMailRule(rule)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not update rule"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) openRecurringWrite(w http.ResponseWriter, r *http.Request) (sessionClaims, recurringMailStore, directory.RecurringMailSettings, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, directory.RecurringMailSettings{}, false
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "recurring mail unavailable"})
		return sessionClaims{}, nil, directory.RecurringMailSettings{}, false
	}
	st, err := effectiveRecurringSettings(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read policy"})
		return sessionClaims{}, nil, directory.RecurringMailSettings{}, false
	}
	if !st.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "recurring scheduled emails disabled by policy"})
		return sessionClaims{}, nil, directory.RecurringMailSettings{}, false
	}
	return c, store, st, true
}

func (s *Server) buildAndValidateRule(w http.ResponseWriter, c sessionClaims, st directory.RecurringMailSettings, req recurringRuleReq, id, status string) (directory.RecurringMailRule, bool) {
	fromAddr := strings.TrimSpace(req.From)
	if fromAddr == "" {
		fromAddr = c.Email
	}
	if _, _, allowed := s.resolveSender(c.Email, fromAddr); !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sender identity not allowed"})
		return directory.RecurringMailRule{}, false
	}
	to, cc, bcc := cleanAddrList(req.To), cleanAddrList(req.Cc), cleanAddrList(req.Bcc)
	if !s.validateRuleRecipients(w, st, to, cc, bcc) {
		return directory.RecurringMailRule{}, false
	}
	cronExpr, tz, nextRun, ok := validateRuleSchedule(w, st, req)
	if !ok {
		return directory.RecurringMailRule{}, false
	}
	timeout := req.ApprovalTimeoutMinutes
	if timeout <= 0 {
		timeout = st.DefaultApprovalTimeoutMinutes
	}
	nextTrig := recurring.ComputeTriggerAt(nextRun, req.RequireApproval, req.ApprovalLeadMinutes)
	if status == "" {
		status = directory.RecurringRuleActive
	}
	return directory.RecurringMailRule{
		ID: id, UserEmail: c.Email, FromAddr: fromAddr, MailboxPath: c.Mailbox,
		Name: strings.TrimSpace(req.Name), To: to, Cc: cc, Bcc: bcc,
		SubjectTemplate: req.SubjectTemplate, BodyTemplate: req.BodyTemplate,
		IsHTML: req.IsHTML, SaveSentCopy: req.SaveSentCopy,
		ScheduleKind: defaultScheduleKind(req.ScheduleKind), CronExpr: cronExpr, Timezone: tz,
		StartsAt: req.StartsAt, EndsAt: req.EndsAt, MaxOccurrences: req.MaxOccurrences,
		RequireApproval: req.RequireApproval, ApprovalLeadMinutes: req.ApprovalLeadMinutes,
		ApprovalTimeoutMinutes: timeout, Status: status,
		NextRunAt: nextRun, NextTriggerAt: nextTrig,
	}, true
}

func defaultScheduleKind(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return recurring.KindWeekly
	}
	return k
}

func cleanAddrList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, a := range in {
		if t := strings.TrimSpace(a); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) validateRuleRecipients(w http.ResponseWriter, st directory.RecurringMailSettings, to, cc, bcc []string) bool {
	total := len(to) + len(cc) + len(bcc)
	if total == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least one recipient is required"})
		return false
	}
	if total > st.MaxRecipientsPerRule {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "recipient count exceeds policy limit"})
		return false
	}
	if bad, found := firstUnusableAddress(to, cc, bcc); found {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid email address: " + bad})
		return false
	}
	return s.checkRecurringExternalAllowed(w, st, to, cc, bcc)
}

func (s *Server) checkRecurringExternalAllowed(w http.ResponseWriter, st directory.RecurringMailSettings, groups ...[]string) bool {
	if st.AllowExternal {
		return true
	}
	ld, ok := s.localDomainChecker()
	if !ok {
		return true
	}
	for _, grp := range groups {
		for _, addr := range grp {
			dom := ""
			if idx := strings.LastIndexByte(addr, '@'); idx >= 0 {
				dom = addr[idx+1:]
			}
			local, err := ld.IsLocalDomain(dom)
			if err != nil || !local {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "external recipients are disabled by policy"})
				return false
			}
		}
	}
	return true
}

func (s *Server) localDomainChecker() (interface{ IsLocalDomain(string) (bool, error) }, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if ld, ok := cands[i].(interface{ IsLocalDomain(string) (bool, error) }); ok && ld != nil {
			return ld, true
		}
	}
	return nil, false
}

func validateRuleSchedule(w http.ResponseWriter, st directory.RecurringMailSettings, req recurringRuleReq) (string, string, int64, bool) {
	cronExpr, err := resolveRuleCron(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return "", "", 0, false
	}
	tz := normalizeTimezone(req.Timezone)
	now := time.Now().UTC()
	gap, err := recurring.MinGapMinutes(cronExpr, tz, now)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return "", "", 0, false
	}
	if gap < st.MinIntervalMinutes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "schedule interval is below minimum policy"})
		return "", "", 0, false
	}
	times, err := recurring.NextOccurrences(cronExpr, tz, now, req.StartsAt, req.EndsAt, 1)
	if err != nil || len(times) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "schedule has no future occurrences"})
		return "", "", 0, false
	}
	return cronExpr, tz, times[0].Unix(), true
}

func (s *Server) handleDeleteRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	if err := store.DeleteRecurringMailRule(r.PathValue("id"), c.Email); errors.Is(err, directory.ErrRecurringRuleNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete rule"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePauseRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	s.setRecurringStatus(w, r, directory.RecurringRulePaused)
}

func (s *Server) handleResumeRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	s.setRecurringStatus(w, r, directory.RecurringRuleActive)
}

func (s *Server) setRecurringStatus(w http.ResponseWriter, r *http.Request, target string) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	rule, found, err := store.GetRecurringMailRuleForUser(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	nextRun, nextTrig := int64(0), int64(0)
	if target == directory.RecurringRuleActive {
		times, nErr := recurring.NextOccurrences(rule.CronExpr, rule.Timezone, time.Now().UTC(), rule.StartsAt, rule.EndsAt, 1)
		if nErr != nil || len(times) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rule has no future occurrences"})
			return
		}
		nextRun = times[0].Unix()
		nextTrig = recurring.ComputeTriggerAt(nextRun, rule.RequireApproval, rule.ApprovalLeadMinutes)
	}
	updated, err := store.SetRecurringMailRuleStatus(rule.ID, c.Email, target, nextRun, nextTrig)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not update rule status"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRunNowRecurringMailRule(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openRecurringWrite(w, r)
	if !ok {
		return
	}
	rule, found, err := store.GetRecurringMailRuleForUser(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	run, execErr := s.executeRecurringRule(store, st, rule, time.Now().UTC(), false)
	if execErr != nil {
		logError("recurring-run-now", execErr, logging.Fields{"rule_id": rule.ID})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not execute rule"})
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (s *Server) handleListRecurringMailRuns(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"runs": []directory.RecurringMailRun{}})
		return
	}
	runs, err := store.ListRecurringMailRunsForUser(c.Email, r.URL.Query().Get("ruleId"), r.URL.Query().Get("status"), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list runs"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleApproveRecurringMailRun(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openRecurringWrite(w, r)
	if !ok {
		return
	}
	runID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || runID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid run id"})
		return
	}
	run, found, err := store.GetRecurringMailRunForUser(runID, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	if run.Status != directory.RecurringRunAwaiting {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "run is not awaiting approval"})
		return
	}
	if run.ApprovalExpiresAt > 0 && run.ApprovalExpiresAt <= time.Now().Unix() {
		s.expireOneRun(store, run)
		writeJSON(w, http.StatusGone, map[string]string{"error": "approval window expired"})
		return
	}
	s.deliverApprovedRun(w, c, store, st, run)
}

func (s *Server) deliverApprovedRun(w http.ResponseWriter, c sessionClaims, store recurringMailStore, st directory.RecurringMailSettings, run directory.RecurringMailRun) {
	rule, found, err := store.GetRecurringMailRuleForUser(run.RuleID, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "parent rule not found"})
		return
	}
	if _, _, allowed := s.resolveSender(c.Email, rule.FromAddr); !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "sender identity no longer authorized"})
		return
	}
	if !s.checkRecurringExternalAllowed(w, st, rule.To, rule.Cc, rule.Bcc) {
		return
	}
	raw, sendTo, usedDraft, bErr := s.buildApprovedPayload(c, rule, run)
	if bErr != nil {
		s.recordRunTransition(store, run.ID, c.Email, directory.RecurringRunFailed, bErr.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not prepare message"})
		return
	}
	now := time.Now().UTC()
	_, keepOwn, sErr := mta.SendAndRelayWithDLP(s.accounts, s.spool, c.Email, sendTo, raw, now, mta.DLPSendOptions{})
	if sErr != nil {
		s.recordRunTransition(store, run.ID, c.Email, directory.RecurringRunFailed, sErr.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delivery failed"})
		return
	}
	s.finishApprovedDelivery(c.Mailbox, rule, run, raw, keepOwn, usedDraft)
	s.recordRunTransition(store, run.ID, c.Email, directory.RecurringRunSent, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": directory.RecurringRunSent})
}

func (s *Server) buildApprovedPayload(c sessionClaims, rule directory.RecurringMailRule, run directory.RecurringMailRun) ([]byte, []string, bool, error) {
	sendTo := collectRecipients(rule.To, rule.Cc, rule.Bcc)
	if run.DraftUID > 0 {
		if raw, ok := readDraftBytes(c.Mailbox, run.DraftUID); ok {
			return raw, draftEnvelopeRecipients(raw, sendTo), true, nil
		}
	}
	representing, sender, ok := s.resolveSender(c.Email, rule.FromAddr)
	if !ok {
		return nil, nil, false, errors.New("sender not allowed")
	}
	raw, err := s.buildOutgoing(representing, sender, sendRequest{
		To: rule.To, Cc: rule.Cc, Bcc: rule.Bcc,
		Subject: run.RenderedSubject, Body: run.RenderedBody, IsHTML: rule.IsHTML,
	})
	return raw, sendTo, false, err
}

func readDraftBytes(mailboxPath string, uid uint32) ([]byte, bool) {
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return nil, false
	}
	defer closeStore(st)
	raw, err := st.GetMessageRaw(int64(mapi.PrivateFIDDraft), uid)
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

func draftEnvelopeRecipients(raw []byte, fallback []string) []string {
	env, err := mime.ParseEnvelope(raw)
	if err != nil {
		return fallback
	}
	rec := collectRecipients(addrEmails(env.To), addrEmails(env.Cc), addrEmails(env.Bcc))
	if len(rec) == 0 {
		return fallback
	}
	return rec
}

func (s *Server) finishApprovedDelivery(mailboxPath string, rule directory.RecurringMailRule, run directory.RecurringMailRun, raw []byte, keepOwn, usedDraft bool) {
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return
	}
	defer closeStore(st)
	if rule.SaveSentCopy && keepOwn {
		fileSentCopy(st, raw, rule.UserEmail, "recurring-mail")
	}
	if usedDraft && run.DraftUID > 0 {
		if dErr := st.DeleteMessage(int64(mapi.PrivateFIDDraft), run.DraftUID); dErr != nil {
			logError("recurring-draft-delete", dErr, logging.Fields{"uid": run.DraftUID})
		}
	}
}

func (s *Server) handleSkipRecurringMailRun(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.recurringDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	runID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || runID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid run id"})
		return
	}
	run, found, err := store.GetRecurringMailRunForUser(runID, c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "run not found"})
		return
	}
	okTrans, err := store.TransitionRecurringMailRun(runID, c.Email, directory.RecurringRunAwaiting, directory.RecurringRunSkipped, "", time.Now().Unix())
	if err != nil || !okTrans {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "run is not awaiting approval"})
		return
	}
	if run.DraftUID > 0 {
		removeDraftUID(c.Mailbox, run.DraftUID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": directory.RecurringRunSkipped})
}

func removeDraftUID(mailboxPath string, uid uint32) {
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return
	}
	defer closeStore(st)
	if err := st.DeleteMessage(int64(mapi.PrivateFIDDraft), uid); err != nil {
		logError("recurring-draft-skip-delete", err, logging.Fields{"uid": uid})
	}
}

func (s *Server) expireOneRun(store recurringMailStore, run directory.RecurringMailRun) {
	if _, err := store.TransitionRecurringMailRun(run.ID, run.UserEmail, directory.RecurringRunAwaiting, directory.RecurringRunExpired, "approval expired", time.Now().Unix()); err != nil {
		logError("recurring-expire-run", err, logging.Fields{"run_id": run.ID})
	}
}

func (s *Server) recordRunTransition(store recurringMailStore, runID int64, email, status, errMsg string) {
	if _, err := store.TransitionRecurringMailRun(runID, email, directory.RecurringRunAwaiting, status, errMsg, time.Now().Unix()); err != nil {
		logError("recurring-run-transition", err, logging.Fields{"run_id": runID, "status": status})
	}
}

// StartRecurringMailWorker polls due recurring scheduled email rules across pods
// using FOR UPDATE SKIP LOCKED and expires overdue approval drafts fail-closed.
func (s *Server) StartRecurringMailWorker(ctx context.Context) {
	store, ok := s.recurringDB()
	if !ok {
		return
	}
	poll := time.NewTicker(recurringPollInterval)
	defer poll.Stop()
	var lastMaint time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-poll.C:
			s.runRecurringTick(store, now)
			if lastMaint.IsZero() || now.Sub(lastMaint) >= recurringMaintInterval {
				lastMaint = now
				s.runRecurringMaintenance(store, now)
			}
		}
	}
}

func (s *Server) runRecurringTick(store recurringMailStore, now time.Time) {
	st, err := effectiveRecurringSettings(store)
	if err != nil || !st.Enabled {
		return
	}
	rule, found, err := store.ClaimDueRecurringMailRule(s.undoWorkerID, now.Unix(), now.Unix()-recurringStaleSec)
	if err != nil || !found {
		return
	}
	if _, execErr := s.executeRecurringRule(store, st, rule, now.UTC(), true); execErr != nil {
		logError("recurring-execute", execErr, logging.Fields{"rule_id": rule.ID})
	}
}

func (s *Server) executeRecurringRule(store recurringMailStore, st directory.RecurringMailSettings, rule directory.RecurringMailRule, now time.Time, advance bool) (directory.RecurringMailRun, error) {
	runNum := rule.OccurrenceCount + 1
	fireTime := now
	if advance && rule.NextRunAt > 0 {
		fireTime = time.Unix(rule.NextRunAt, 0).UTC()
	}
	subj, body := recurring.RenderTemplate(rule.SubjectTemplate, rule.BodyTemplate, rule.IsHTML, fireTime, rule.Timezone, runNum)
	run := directory.RecurringMailRun{
		RuleID: rule.ID, UserID: rule.UserID, UserEmail: rule.UserEmail,
		RunNumber: runNum, ScheduledFor: fireTime.Unix(),
		RenderedSubject: subj, RenderedBody: body,
	}
	if rule.RequireApproval {
		s.stageApprovalDraft(rule, &run, now)
	} else {
		s.sendRecurringImmediate(st, rule, &run, now)
	}
	adv := computeNextAdvance(rule, run, runNum, now, advance)
	return store.RecordRecurringMailRunAndAdvance(run, adv)
}

func (s *Server) stageApprovalDraft(rule directory.RecurringMailRule, run *directory.RecurringMailRun, now time.Time) {
	raw, err := s.buildDraft(rule.UserEmail, sendRequest{
		To: rule.To, Cc: rule.Cc, Bcc: rule.Bcc,
		Subject: run.RenderedSubject, Body: run.RenderedBody, IsHTML: rule.IsHTML,
	})
	if err != nil {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = fmt.Sprintf("draft build failed: %v", err)
		return
	}
	uid, err := appendRecurringDraft(s.resolveMailboxPath(rule), raw, now)
	if err != nil {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = fmt.Sprintf("draft save failed: %v", err)
		return
	}
	timeout := rule.ApprovalTimeoutMinutes
	if timeout <= 0 {
		timeout = directory.DefaultRecurringApprovalTimeoutMin
	}
	run.DraftUID = uid
	run.Status = directory.RecurringRunAwaiting
	run.ApprovalExpiresAt = now.Unix() + int64(timeout)*60
}

func (s *Server) sendRecurringImmediate(st directory.RecurringMailSettings, rule directory.RecurringMailRule, run *directory.RecurringMailRun, now time.Time) {
	representing, sender, allowed := s.resolveSender(rule.UserEmail, rule.FromAddr)
	if !allowed {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = "sender identity no longer authorized"
		return
	}
	if !st.AllowExternal && s.hasExternalRecipient(rule.To, rule.Cc, rule.Bcc) {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = "external recipients disabled by policy"
		return
	}
	raw, err := s.buildOutgoing(representing, sender, sendRequest{
		To: rule.To, Cc: rule.Cc, Bcc: rule.Bcc,
		Subject: run.RenderedSubject, Body: run.RenderedBody, IsHTML: rule.IsHTML,
	})
	if err != nil {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = fmt.Sprintf("build failed: %v", err)
		return
	}
	rcpts := collectRecipients(rule.To, rule.Cc, rule.Bcc)
	_, keepOwn, sErr := mta.SendAndRelayWithDLP(s.accounts, s.spool, rule.UserEmail, rcpts, raw, now, mta.DLPSendOptions{})
	if sErr != nil {
		run.Status = directory.RecurringRunFailed
		run.ErrorMsg = sErr.Error()
		return
	}
	if rule.SaveSentCopy && keepOwn {
		s.fileRecurringSentCopy(rule, raw)
	}
	run.Status = directory.RecurringRunSent
	run.ExecutedAt = now.Unix()
}

func (s *Server) hasExternalRecipient(groups ...[]string) bool {
	ld, ok := s.localDomainChecker()
	if !ok {
		return false
	}
	for _, grp := range groups {
		for _, addr := range grp {
			idx := strings.LastIndexByte(addr, '@')
			if idx < 0 {
				return true
			}
			local, err := ld.IsLocalDomain(addr[idx+1:])
			if err != nil || !local {
				return true
			}
		}
	}
	return false
}

func (s *Server) resolveMailboxPath(rule directory.RecurringMailRule) string {
	if resolved, ok := s.accounts.Resolve(rule.UserEmail); ok && resolved != "" {
		return resolved
	}
	return rule.MailboxPath
}

func appendRecurringDraft(mailboxPath string, raw []byte, now time.Time) (uint32, error) {
	st, err := objectstore.OpenExisting(mailboxPath)
	if err != nil {
		return 0, err
	}
	defer closeStore(st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDDraft), raw, now, objectstore.FlagSeen)
	if err != nil {
		return 0, err
	}
	return info.UID, nil
}

func (s *Server) fileRecurringSentCopy(rule directory.RecurringMailRule, raw []byte) {
	st, err := objectstore.OpenExisting(s.resolveMailboxPath(rule))
	if err != nil {
		return
	}
	defer closeStore(st)
	fileSentCopy(st, raw, rule.UserEmail, "recurring-mail")
}

func computeNextAdvance(rule directory.RecurringMailRule, run directory.RecurringMailRun, runNum int, now time.Time, advance bool) directory.RecurringAdvanceUpdate {
	adv := directory.RecurringAdvanceUpdate{
		RuleID: rule.ID, OccurrenceCount: runNum,
		NextRunAt: rule.NextRunAt, NextTriggerAt: rule.NextTriggerAt,
		LastRunAt: now.Unix(), LastStatus: run.Status, LastError: run.ErrorMsg, Status: rule.Status,
	}
	if !advance {
		return adv
	}
	if rule.MaxOccurrences > 0 && runNum >= rule.MaxOccurrences {
		adv.NextRunAt, adv.NextTriggerAt, adv.Status = 0, 0, directory.RecurringRuleCompleted
		return adv
	}
	times, err := recurring.NextOccurrences(rule.CronExpr, rule.Timezone, now, rule.StartsAt, rule.EndsAt, 1)
	if err != nil || len(times) == 0 {
		adv.NextRunAt, adv.NextTriggerAt, adv.Status = 0, 0, directory.RecurringRuleCompleted
		return adv
	}
	adv.NextRunAt = times[0].Unix()
	adv.NextTriggerAt = recurring.ComputeTriggerAt(adv.NextRunAt, rule.RequireApproval, rule.ApprovalLeadMinutes)
	return adv
}

func (s *Server) runRecurringMaintenance(store recurringMailStore, now time.Time) {
	if _, err := store.ExpireAwaitingRecurringMailRuns(now.Unix()); err != nil {
		logError("recurring-expire-sweep", err, logging.Fields{})
	}
	if _, err := store.PruneOldRecurringMailRuns(now.Unix() - recurringPruneSec); err != nil {
		logError("recurring-prune", err, logging.Fields{})
	}
}
