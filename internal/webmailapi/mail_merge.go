package webmailapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxvcard"
	"hermex/internal/signature"
)

const (
	mailMergePollInterval  = 1 * time.Second
	mailMergeMaintInterval = 5 * time.Minute
	mailMergeStaleAfterSec = 300
	mailMergePruneAfterSec = 30 * 24 * 3600
	mailMergePreviewLimit  = 10
)

type mailMergeStore interface {
	GetMailMergeSettings() (directory.MailMergeSettings, bool, error)
	CreateMailMergeJob(directory.MailMergeCreateInput) (directory.MailMergeJob, error)
	CountUserMailMergeJobsSince(userEmail string, sinceUnix int64) (int, error)
	ListMailMergeJobsForUser(userEmail string, limit int) ([]directory.MailMergeJob, error)
	GetMailMergeJobForUser(id, userEmail string) (directory.MailMergeJob, bool, error)
	CancelMailMergeJob(id, userEmail string, nowUnix int64) (directory.MailMergeJob, error)
	ClaimNextMailMergeRecipient(workerID string, nowUnix int64) (directory.MailMergeWorkItem, bool, error)
	CompleteMailMergeRecipient(recID int64, jobID, status, renderedSubject, errMsg string, nowUnix int64) error
	ReclaimStaleMailMergeRecipients(staleBefore int64) (int64, error)
	PruneOldMailMergeJobs(olderThan int64) (int64, error)
}

func (s *Server) mailMergeDB() (mailMergeStore, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if db, ok := cands[i].(mailMergeStore); ok && db != nil {
			return db, true
		}
	}
	return nil, false
}

func effectiveWebmailMergeSettings(store mailMergeStore) (directory.MailMergeSettings, error) {
	st, found, err := store.GetMailMergeSettings()
	if err != nil {
		return directory.MailMergeSettings{}, err
	}
	if !found {
		return directory.DefaultMailMergeSettings(), nil
	}
	return st, nil
}

type mailMergeSourceItem struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Label   string `json:"label"`
	Members int    `json:"members"`
}

type mailMergeInputReq struct {
	SourceType      string `json:"sourceType"`
	SourceID        string `json:"sourceId"`
	CSV             string `json:"csv"`
	From            string `json:"from"`
	SubjectTemplate string `json:"subjectTemplate"`
	BodyTemplate    string `json:"bodyTemplate"`
	IsHTML          bool   `json:"isHtml"`
	SaveSentCopy    bool   `json:"saveSentCopy"`
}

type mailMergePreviewRow struct {
	Email           string   `json:"email"`
	RenderedSubject string   `json:"renderedSubject"`
	RenderedBody    string   `json:"renderedBody"`
	MissingVars     []string `json:"missingVars,omitempty"`
}

type mailMergePreviewResp struct {
	Headers    []string                  `json:"headers"`
	EmailCol   string                    `json:"emailCol"`
	TotalValid int                       `json:"totalValid"`
	Errors     []signature.MergeRowError `json:"errors,omitempty"`
	Samples    []mailMergePreviewRow     `json:"samples"`
}

func (s *Server) handleMailMergeSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.mailMergeDB()
	if !ok {
		writeJSON(w, http.StatusOK, directory.DefaultMailMergeSettings())
		return
	}
	st, err := effectiveWebmailMergeSettings(store)
	if err != nil {
		logError("mail-merge-settings", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load mail merge settings"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleMailMergeSources(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	out := make([]mailMergeSourceItem, 0)
	out = append(out, s.loadContactGroupSources(c.Mailbox)...)
	out = append(out, s.loadOwnedMListSources(c.Email)...)
	writeJSON(w, http.StatusOK, map[string]any{"sources": out})
}

func (s *Server) loadContactGroupSources(mailbox string) []mailMergeSourceItem {
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return nil
	}
	defer closeStore(st)
	objs, err := st.ListFolderObjects(mapi.PrivateFIDContacts)
	if err != nil {
		return nil
	}
	var out []mailMergeSourceItem
	for i := range objs {
		msg, gErr := st.OpenMessage(objs[i].ID)
		if gErr != nil || msg == nil || !oxvcard.IsDistListClass(propString(msg, mapi.PrMessageClass)) {
			continue
		}
		opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
		name := oxvcard.ReadDistListName(msg, opt)
		members := oxvcard.ReadDistListMemberEmails(msg, opt)
		out = append(out, mailMergeSourceItem{
			Type:    "contact_group",
			ID:      strconv.FormatInt(objs[i].ID, 10),
			Label:   name,
			Members: len(members),
		})
	}
	return out
}

func (s *Server) loadOwnedMListSources(email string) []mailMergeSourceItem {
	gd, ok := s.auth.(groupDir)
	if !ok {
		return nil
	}
	owned, err := ownedInScope(gd, s.accounts, email)
	if err != nil {
		return nil
	}
	out := make([]mailMergeSourceItem, 0, len(owned))
	for i := range owned {
		members, mErr := loadOwnedGroupMembers(gd, owned[i])
		if mErr != nil {
			continue
		}
		out = append(out, mailMergeSourceItem{
			Type:    "mlist",
			ID:      owned[i].Listname,
			Label:   owned[i].Listname,
			Members: len(members),
		})
	}
	return out
}

func (s *Server) resolveMergeRecipients(c sessionClaims, req mailMergeInputReq, maxRows int) (signature.ParsedCSV, string, error) {
	switch strings.ToLower(strings.TrimSpace(req.SourceType)) {
	case "csv", "":
		parsed, err := signature.ParseMergeCSV([]byte(req.CSV), maxRows)
		return parsed, "csv", err
	case "contact_group":
		return s.resolveContactGroupMerge(c.Mailbox, req.SourceID, maxRows)
	case "mlist":
		return s.resolveMListMerge(c.Email, req.SourceID, maxRows)
	default:
		return signature.ParsedCSV{}, "", errors.New("unsupported mail merge sourceType")
	}
}

func (s *Server) resolveContactGroupMerge(mailbox, rawID string, maxRows int) (signature.ParsedCSV, string, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
	if err != nil || id <= 0 {
		return signature.ParsedCSV{}, "", errors.New("invalid contact group id")
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		return signature.ParsedCSV{}, "", errors.New("mailbox unavailable")
	}
	defer closeStore(st)
	msg, err := st.OpenMessage(id)
	if err != nil || msg == nil || !oxvcard.IsDistListClass(propString(msg, mapi.PrMessageClass)) {
		return signature.ParsedCSV{}, "", errors.New("contact group not found")
	}
	opt := oxvcard.Options{Resolver: st.GetNamedPropIDs}
	label := oxvcard.ReadDistListName(msg, opt)
	if label == "" {
		label = rawID
	}
	return buildMergeFromAddrs(oxvcard.ReadDistListMemberEmails(msg, opt), maxRows), label, nil
}

func (s *Server) resolveMListMerge(callerEmail, listAddr string, maxRows int) (signature.ParsedCSV, string, error) {
	gd, ok := s.auth.(groupDir)
	if !ok {
		return signature.ParsedCSV{}, "", errors.New("distribution lists unavailable")
	}
	info, owned := findOwnedList(gd, s.accounts, callerEmail, listAddr)
	if !owned {
		return signature.ParsedCSV{}, "", errors.New("you do not own this distribution group")
	}
	members, err := loadOwnedGroupMembers(gd, info)
	if err != nil {
		return signature.ParsedCSV{}, "", err
	}
	return buildMergeFromAddrs(members, maxRows), info.Listname, nil
}

func buildMergeFromAddrs(addrs []string, maxRows int) signature.ParsedCSV {
	out := signature.ParsedCSV{Headers: []string{"email", "name"}, EmailCol: "email"}
	seen := make(map[string]bool)
	for i := range addrs {
		if maxRows > 0 && len(out.Recipients) >= maxRows {
			break
		}
		raw := strings.TrimSpace(addrs[i])
		if raw == "" || strings.ContainsAny(raw, "\r\n") {
			continue
		}
		parsed, err := mail.ParseAddress(raw)
		if err != nil || parsed.Address == "" {
			out.Errors = append(out.Errors, signature.MergeRowError{Row: i + 1, Reason: "invalid email address"})
			continue
		}
		email := strings.ToLower(strings.TrimSpace(parsed.Address))
		if seen[email] {
			continue
		}
		seen[email] = true
		name := strings.TrimSpace(parsed.Name)
		if name == "" {
			name = email
		}
		out.Recipients = append(out.Recipients, signature.MergeRow{
			Email: email,
			Vars:  map[string]string{"email": email, "name": name},
		})
	}
	return out
}

func (s *Server) handleMailMergePreview(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req mailMergeInputReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	maxRows := directory.DefaultMailMergeMaxRecipients
	if store, has := s.mailMergeDB(); has {
		if st, err := effectiveWebmailMergeSettings(store); err == nil {
			maxRows = st.MaxRecipientsPerJob
		}
	}
	parsed, label, err := s.resolveMergeRecipients(c, req, maxRows)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if label == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mail merge source"})
		return
	}
	n := min(len(parsed.Recipients), mailMergePreviewLimit)
	samples := make([]mailMergePreviewRow, 0, n)
	for i := range n {
		row := parsed.Recipients[i]
		subj, body, missing := signature.RenderMergeMessage(req.SubjectTemplate, req.BodyTemplate, req.IsHTML, row.Vars)
		samples = append(samples, mailMergePreviewRow{
			Email: row.Email, RenderedSubject: subj, RenderedBody: body, MissingVars: missing,
		})
	}
	writeJSON(w, http.StatusOK, mailMergePreviewResp{
		Headers: parsed.Headers, EmailCol: parsed.EmailCol,
		TotalValid: len(parsed.Recipients), Errors: parsed.Errors, Samples: samples,
	})
}

func (s *Server) handleCreateMailMergeJob(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.mailMergeDB()
	if !hasStore {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "mail merge unavailable"})
		return
	}
	var req mailMergeInputReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	representing, _, allowed := s.resolveSenderAudit(r, c, req.From)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you may not send as this address"})
		return
	}
	st, err := s.checkMailMergePolicy(w, store, c.Email)
	if err != nil {
		return
	}
	parsed, label, err := s.resolveMergeRecipients(c, req, st.MaxRecipientsPerJob)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !s.allowMergeDestinations(w, st, parsed.Recipients) {
		return
	}
	rcpts := toDirMergeRecipients(parsed.Recipients)
	job, err := store.CreateMailMergeJob(directory.MailMergeCreateInput{
		UserEmail: c.Email, FromAddr: representing, MailboxPath: c.Mailbox,
		SourceType: req.SourceType, SourceLabel: label,
		SubjectTemplate: req.SubjectTemplate, BodyTemplate: req.BodyTemplate,
		IsHTML: req.IsHTML, SaveSentCopy: req.SaveSentCopy, Recipients: rcpts,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSONStatus(w, http.StatusCreated, job)
}

func (s *Server) checkMailMergePolicy(w http.ResponseWriter, store mailMergeStore, email string) (directory.MailMergeSettings, error) {
	st, err := effectiveWebmailMergeSettings(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load mail merge settings"})
		return directory.MailMergeSettings{}, err
	}
	if !st.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "mail merge is disabled by policy"})
		return directory.MailMergeSettings{}, errors.New("disabled")
	}
	cnt, err := store.CountUserMailMergeJobsSince(email, time.Now().Add(-24*time.Hour).Unix())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not check mail merge quota"})
		return directory.MailMergeSettings{}, err
	}
	if cnt >= st.MaxJobsPerDay {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "daily mail merge job limit reached"})
		return directory.MailMergeSettings{}, errors.New("quota")
	}
	return st, nil
}

func (s *Server) allowMergeDestinations(w http.ResponseWriter, st directory.MailMergeSettings, rows []signature.MergeRow) bool {
	if len(rows) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no valid recipients found"})
		return false
	}
	if st.AllowExternal {
		return true
	}
	cDir, ok := s.centralSignatureDir()
	if !ok {
		return true
	}
	ld, ok := cDir.(interface{ IsLocalDomain(string) (bool, error) })
	if !ok {
		return true
	}
	for i := range rows {
		dom := ""
		if idx := strings.LastIndexByte(rows[i].Email, '@'); idx >= 0 {
			dom = rows[i].Email[idx+1:]
		}
		local, err := ld.IsLocalDomain(dom)
		if err != nil || !local {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "external recipients are disabled for mail merge"})
			return false
		}
	}
	return true
}

func toDirMergeRecipients(rows []signature.MergeRow) []directory.MailMergeRecipientInput {
	out := make([]directory.MailMergeRecipientInput, len(rows))
	for i := range rows {
		out[i] = directory.MailMergeRecipientInput{Email: rows[i].Email, Vars: rows[i].Vars}
	}
	return out
}

func (s *Server) handleListMailMergeJobs(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.mailMergeDB()
	if !hasStore {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []directory.MailMergeJob{}})
		return
	}
	jobs, err := store.ListMailMergeJobsForUser(c.Email, 50)
	if err != nil {
		logError("mail-merge-list", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list mail merge jobs"})
		return
	}
	if jobs == nil {
		jobs = []directory.MailMergeJob{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) handleGetMailMergeJob(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.mailMergeDB()
	if !hasStore {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mail merge job not found"})
		return
	}
	job, found, err := store.GetMailMergeJobForUser(r.PathValue("id"), c.Email)
	if err != nil {
		logError("mail-merge-get", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load mail merge job"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mail merge job not found"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleCancelMailMergeJob(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, hasStore := s.mailMergeDB()
	if !hasStore {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mail merge job not found"})
		return
	}
	job, err := store.CancelMailMergeJob(r.PathValue("id"), c.Email, time.Now().Unix())
	if errors.Is(err, directory.ErrMailMergeNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mail merge job not found"})
		return
	}
	if err != nil {
		logError("mail-merge-cancel", err, logging.Fields{"user": c.Email})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not cancel mail merge job"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		logError("write-json-status", err, logging.Fields{})
	}
}

// StartMailMergeWorker polls queued Mail Merge recipients across pods using
// FOR UPDATE SKIP LOCKED and sends personalized messages with throttling.
func (s *Server) StartMailMergeWorker(ctx context.Context) {
	store, ok := s.mailMergeDB()
	if !ok {
		return
	}
	poll := time.NewTicker(mailMergePollInterval)
	defer poll.Stop()
	lastMaint := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-poll.C:
			s.runMailMergeTick(ctx, store, now)
			if lastMaint.IsZero() || now.Sub(lastMaint) >= mailMergeMaintInterval {
				lastMaint = now
				s.runMailMergeMaintenance(store, now)
			}
		}
	}
}

func (s *Server) runMailMergeTick(ctx context.Context, store mailMergeStore, now time.Time) {
	item, found, err := store.ClaimNextMailMergeRecipient(s.undoWorkerID, now.Unix())
	if err != nil {
		logError("mail-merge-claim", err, logging.Fields{})
		return
	}
	if !found {
		return
	}
	s.deliverOneMailMergeItem(store, item, now)
	if st, sErr := effectiveWebmailMergeSettings(store); sErr == nil && st.SendDelayMS > 0 {
		timer := time.NewTimer(time.Duration(st.SendDelayMS) * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (s *Server) deliverOneMailMergeItem(store mailMergeStore, item directory.MailMergeWorkItem, now time.Time) {
	subj, body, missing := signature.RenderMergeMessage(item.Job.SubjectTemplate, item.Job.BodyTemplate, item.Job.IsHTML, item.Recipient.Vars)
	if len(missing) > 0 && subj == "" {
		s.completeMergeLogged(store, item, directory.MailMergeRcptFailed, subj, "missing subject vars", now.Unix())
		return
	}
	representing, sender, allowed := s.resolveSender(item.Job.UserEmail, item.Job.FromAddr)
	if !allowed {
		s.completeMergeLogged(store, item, directory.MailMergeRcptFailed, subj, "sender identity no longer authorized", now.Unix())
		return
	}
	req := sendRequest{
		To: []string{item.Recipient.RecipientEmail}, Subject: subj, Body: body, IsHTML: item.Job.IsHTML,
	}
	raw, err := s.buildOutgoing(representing, sender, req)
	if err != nil {
		s.completeMergeLogged(store, item, directory.MailMergeRcptFailed, subj, fmt.Sprintf("build failed: %v", err), now.Unix())
		return
	}
	raw = ensureBulkPrecedence(raw)
	if s.mailMergeRecipientSuppressed(item.Job.FromAddr, item.Recipient.RecipientEmail) {
		s.completeMergeLogged(store, item, directory.MailMergeRcptFailed, subj, "suppressed by VERP bounce policy", now.Unix())
		return
	}
	_, keepOwn, err := mta.SendAndRelayWithVERP(s.accounts, s.spool, item.Job.UserEmail, []string{item.Recipient.RecipientEmail}, raw, now, mta.DLPSendOptions{}, directory.VERPSourceMailMerge, item.Job.FromAddr)
	if err != nil {
		s.completeMergeLogged(store, item, directory.MailMergeRcptFailed, subj, err.Error(), now.Unix())
		return
	}
	if item.Job.SaveSentCopy && keepOwn {
		s.fileMergeSentCopy(item.Job, raw)
	}
	s.completeMergeLogged(store, item, directory.MailMergeRcptSent, subj, "", now.Unix())
}

func ensureBulkPrecedence(raw []byte) []byte {
	hdr := raw
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		hdr = raw[:idx]
	} else if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		hdr = raw[:idx]
	}
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		trimmed := strings.ToLower(strings.TrimSpace(string(line)))
		if strings.HasPrefix(trimmed, "precedence:") {
			return raw
		}
	}
	out := make([]byte, 0, len("Precedence: bulk\r\n")+len(raw))
	out = append(out, "Precedence: bulk\r\n"...)
	out = append(out, raw...)
	return out
}

type mailMergeVERPStore interface {
	GetVERPBounceSettings() (directory.VERPBounceSettings, bool, error)
	IsVERPMemberMuted(sourceType, sourceAddr, recipient string) (bool, error)
}

func (s *Server) mailMergeRecipientSuppressed(sourceAddr, recipient string) bool {
	cands := []any{s.accounts, s.auth}
	for _, cand := range cands {
		vs, ok := cand.(mailMergeVERPStore)
		if !ok || vs == nil {
			continue
		}
		cfg, _, err := vs.GetVERPBounceSettings()
		if err != nil || !cfg.Enabled || !cfg.SuppressMailMerge {
			return false
		}
		muted, mErr := vs.IsVERPMemberMuted(directory.VERPSourceMailMerge, sourceAddr, recipient)
		return mErr == nil && muted
	}
	return false
}

func (s *Server) fileMergeSentCopy(job directory.MailMergeJob, raw []byte) {
	path := job.MailboxPath
	if resolved, ok := s.accounts.Resolve(job.UserEmail); ok && resolved != "" {
		path = resolved
	}
	st, err := objectstore.OpenExisting(path)
	if err != nil {
		logError("mail-merge-sent-copy", err, logging.Fields{"user": job.UserEmail})
		return
	}
	defer closeStore(st)
	fileSentCopy(st, raw, job.UserEmail, "mail-merge")
}

func (s *Server) completeMergeLogged(store mailMergeStore, item directory.MailMergeWorkItem, status, subj, errMsg string, nowUnix int64) {
	if err := store.CompleteMailMergeRecipient(item.Recipient.ID, item.Job.ID, status, subj, errMsg, nowUnix); err != nil {
		logError("mail-merge-complete", err, logging.Fields{"job": item.Job.ID, "rcpt": item.Recipient.ID})
	}
}

func (s *Server) runMailMergeMaintenance(store mailMergeStore, now time.Time) {
	if reclaimed, err := store.ReclaimStaleMailMergeRecipients(now.Unix() - mailMergeStaleAfterSec); err != nil {
		logError("mail-merge-reclaim", err, logging.Fields{})
	} else if reclaimed > 0 {
		logError("mail-merge-reclaimed", fmt.Errorf("reclaimed %d stale mail merge rows", reclaimed), logging.Fields{})
	}
	if pruned, err := store.PruneOldMailMergeJobs(now.Unix() - mailMergePruneAfterSec); err != nil {
		logError("mail-merge-prune", err, logging.Fields{})
	} else if pruned < 0 {
		logError("mail-merge-prune-count", errors.New("unexpected negative prune count"), logging.Fields{})
	}
}
