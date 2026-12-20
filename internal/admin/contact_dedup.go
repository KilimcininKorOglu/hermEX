package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/contactdedup"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type contactDedupSettingsPatch struct {
	Enabled                 *bool    `json:"enabled"`
	AllowGALEnrichment      *bool    `json:"allow_gal_enrichment"`
	AllowMailEnrichment     *bool    `json:"allow_mail_enrichment"`
	AllowCrossFolder        *bool    `json:"allow_cross_folder"`
	NameSimilarityThreshold *float64 `json:"name_similarity_threshold"`
	MaxMailScanMessages     *int     `json:"max_mail_scan_messages"`
	UndoRetentionDays       *int     `json:"undo_retention_days"`
}

func (s *Server) effectiveContactDedupSettings() (directory.ContactDedupSettings, error) {
	st, found, err := s.dir.GetContactDedupSettings()
	if err != nil {
		return directory.ContactDedupSettings{}, err
	}
	if !found {
		return directory.DefaultContactDedupSettings(), nil
	}
	return st, nil
}

func mergeContactDedupPatch(cur directory.ContactDedupSettings, p contactDedupSettingsPatch) directory.ContactDedupSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowGALEnrichment = orKeep(p.AllowGALEnrichment, cur.AllowGALEnrichment)
	next.AllowMailEnrichment = orKeep(p.AllowMailEnrichment, cur.AllowMailEnrichment)
	next.AllowCrossFolder = orKeep(p.AllowCrossFolder, cur.AllowCrossFolder)
	next.NameSimilarityThreshold = orKeep(p.NameSimilarityThreshold, cur.NameSimilarityThreshold)
	next.MaxMailScanMessages = orKeep(p.MaxMailScanMessages, cur.MaxMailScanMessages)
	next.UndoRetentionDays = orKeep(p.UndoRetentionDays, cur.UndoRetentionDays)
	return next
}

func (s *Server) handleGetContactDedupSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveContactDedupSettings()
	if err != nil {
		s.fail(w, "could not read contact dedup settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetContactDedupSettings(w http.ResponseWriter, r *http.Request) {
	var in contactDedupSettingsPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveContactDedupSettings()
	if err != nil {
		s.fail(w, "could not read contact dedup settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeContactDedupPatch(cur, in)
	if err := directory.ValidateContactDedupSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetContactDedupSettings(next); err != nil {
		s.fail(w, "could not save contact dedup settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveContactDedupSettings()
	if err != nil {
		s.fail(w, "could not read contact dedup settings", err, http.StatusInternalServerError)
		return
	}
	s.auditContactDedupChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) auditContactDedupChange(r *http.Request, actor string, st directory.ContactDedupSettings) {
	s.auditSettingChangeReq(r, actor, "contact_dedup_settings", logging.Fields{
		"enabled":                   st.Enabled,
		"allow_gal_enrichment":      st.AllowGALEnrichment,
		"allow_mail_enrichment":     st.AllowMailEnrichment,
		"allow_cross_folder":        st.AllowCrossFolder,
		"name_similarity_threshold": st.NameSimilarityThreshold,
		"max_mail_scan_messages":    st.MaxMailScanMessages,
		"undo_retention_days":       st.UndoRetentionDays,
	})
}

func (s *Server) fillContactDedupSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetContactDedupSettings()
	if !s.noteRead(failed, "contactDedupSettings", "what.contactDedupSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultContactDedupSettings()
	}
	data["ContactDedupSettings"] = st
}

func contactDedupSettingsFromForm(r *http.Request) (directory.ContactDedupSettings, bool) {
	thr, err := strconv.ParseFloat(strings.TrimSpace(r.PostFormValue("name_similarity_threshold")), 64)
	if err != nil {
		return directory.ContactDedupSettings{}, false
	}
	st := directory.ContactDedupSettings{
		Enabled:                 r.PostFormValue("enabled") == "1",
		AllowGALEnrichment:      r.PostFormValue("allow_gal_enrichment") == "1",
		AllowMailEnrichment:     r.PostFormValue("allow_mail_enrichment") == "1",
		AllowCrossFolder:        r.PostFormValue("allow_cross_folder") == "1",
		NameSimilarityThreshold: thr,
		MaxMailScanMessages:     parseIntOrDefault(r.PostFormValue("max_mail_scan_messages"), directory.DefaultContactDedupMaxMailScan),
		UndoRetentionDays:       parseIntOrDefault(r.PostFormValue("undo_retention_days"), directory.DefaultContactDedupUndoDays),
	}
	if err := directory.ValidateContactDedupSettings(st); err != nil {
		return directory.ContactDedupSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveContactDedupSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := contactDedupSettingsFromForm(r)
	if !valid {
		s.render(w, r, "contact-dedup-settings-panel", s.limitsPageData(r, errorNotice("limits.contactDedupInvalid")))
		return
	}
	if err := s.dir.SetContactDedupSettings(st); err != nil {
		s.render(w, r, "contact-dedup-settings-panel", s.limitsPageData(r, s.failNotice("limits.contactDedupFailed", err)))
		return
	}
	s.auditContactDedupChange(r, cl.Login, st)
	s.render(w, r, "contact-dedup-settings-panel", s.limitsPageData(r, okNotice("limits.contactDedupSaved")))
}

func (s *Server) requireDomainReadUser(w http.ResponseWriter, r *http.Request, email string) (directory.UserDetail, bool) {
	target := strings.TrimSpace(strings.ToLower(email))
	if target == "" {
		http.Error(w, "email is required", http.StatusBadRequest)
		return directory.UserDetail{}, false
	}
	u, found, err := s.dir.GetUser(target)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return directory.UserDetail{}, false
	}
	if !found {
		http.Error(w, "no such user", http.StatusNotFound)
		return directory.UserDetail{}, false
	}
	if !domainReadAllowed(s.adminPerms(claimsOf(r).UserID), u.DomainID) {
		http.Error(w, "forbidden: requires read access to this user's domain", http.StatusForbidden)
		return directory.UserDetail{}, false
	}
	return u, true
}

func (s *Server) execUserContactDedup(u directory.UserDetail, action string, payload any, snapshot json.RawMessage) (podbridge.ContactDedupResp, error) {
	var payRaw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return podbridge.ContactDedupResp{}, err
		}
		payRaw = b
	}
	if nodeID, remote := s.remoteUserNode(u.Username); remote {
		return s.bridge.AdminContactDedup(context.Background(), nodeID, podbridge.ContactDedupReq{
			StorePath: u.Maildir, Action: action, Caller: u.Username,
			PayloadJSON: payRaw, SnapshotJSON: snapshot,
		})
	}
	st, err := objectstore.OpenExisting(u.Maildir)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			s.logger.Warn(logging.Admin, "contact_dedup.store_close", logging.Fields{"email": u.Username, "err": cErr.Error()})
		}
	}()
	return s.runLocalContactDedupAction(st, u.Username, action, payRaw, snapshot)
}

func (s *Server) runLocalContactDedupAction(st *objectstore.Store, user, action string, payRaw, snapRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	switch action {
	case "scan":
		return s.localDedupScan(st, payRaw)
	case "merge":
		return s.localDedupMerge(st, payRaw)
	case "batch_merge":
		return s.localDedupBatchMerge(st, payRaw)
	case "undo":
		return s.localDedupUndo(st, snapRaw)
	case "enrich_scan":
		return s.localEnrichScan(st, user, payRaw)
	case "enrich_apply":
		return s.localEnrichApply(st, payRaw)
	default:
		return podbridge.ContactDedupResp{}, errors.New("unknown action")
	}
}

func (s *Server) localDedupScan(st *objectstore.Store, payRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var opt contactdedup.ScanOptions
	if len(payRaw) > 0 {
		if err := json.Unmarshal(payRaw, &opt); err != nil {
			return podbridge.ContactDedupResp{}, err
		}
	}
	res, err := contactdedup.Scan(st, opt)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return wrapDedupResp(res, nil, nil)
}

func (s *Server) localDedupMerge(st *objectstore.Store, payRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var req contactdedup.MergeRequest
	if err := json.Unmarshal(payRaw, &req); err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	res, snap, err := contactdedup.Merge(st, req)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	var snapRaw json.RawMessage
	if !req.DryRun {
		b, mErr := json.Marshal(snap)
		if mErr != nil {
			return podbridge.ContactDedupResp{}, mErr
		}
		snapRaw = b
	}
	return wrapDedupResp(res, snapRaw, nil)
}

func (s *Server) localDedupBatchMerge(st *objectstore.Store, payRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var req contactdedup.BatchMergeRequest
	if err := json.Unmarshal(payRaw, &req); err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	res, snaps, err := contactdedup.BatchMerge(st, req)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return wrapDedupResp(res, nil, snaps)
}

func (s *Server) localDedupUndo(st *objectstore.Store, snapRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var snap contactdedup.UndoSnapshot
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	if err := contactdedup.Undo(st, snap); err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return wrapDedupResp(map[string]bool{"ok": true}, nil, nil)
}

type adminGALResolver struct {
	dir Directory
}

func (g adminGALResolver) LookupByEmails(caller string, emails []string) (map[string]contactdedup.GALProfile, error) {
	dirSrc, ok := g.dir.(contactdedup.DirectoryGALSource)
	if !ok {
		return nil, nil
	}
	var propSrc contactdedup.UserPropsSource
	if ps, has := g.dir.(contactdedup.UserPropsSource); has {
		propSrc = ps
	}
	return contactdedup.BuildGALProfiles(caller, dirSrc, propSrc, emails), nil
}

func (s *Server) localEnrichScan(st *objectstore.Store, user string, payRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var opt contactdedup.EnrichScanOptions
	if len(payRaw) > 0 {
		if err := json.Unmarshal(payRaw, &opt); err != nil {
			return podbridge.ContactDedupResp{}, err
		}
	}
	res, err := contactdedup.ScanEnrichment(st, user, adminGALResolver{dir: s.dir}, opt)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return wrapDedupResp(res, nil, nil)
}

func (s *Server) localEnrichApply(st *objectstore.Store, payRaw json.RawMessage) (podbridge.ContactDedupResp, error) {
	var body struct {
		Items []contactdedup.EnrichApplyItem `json:"items"`
	}
	if err := json.Unmarshal(payRaw, &body); err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	res, err := contactdedup.ApplyEnrichment(st, body.Items)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return wrapDedupResp(res, nil, nil)
}

func wrapDedupResp(result any, snapRaw json.RawMessage, snaps []contactdedup.UndoSnapshot) (podbridge.ContactDedupResp, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return podbridge.ContactDedupResp{}, err
	}
	return podbridge.ContactDedupResp{
		ResultJSON:    b,
		SnapshotJSON:  snapRaw,
		SnapshotsJSON: snaps,
	}, nil
}

func (s *Server) saveAdminMergeHistory(mailbox, actor string, snapRaw json.RawMessage, days int) int64 {
	var snap contactdedup.UndoSnapshot
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		return 0
	}
	now := time.Now().Unix()
	if days <= 0 {
		days = directory.DefaultContactDedupUndoDays
	}
	id, err := s.dir.CreateContactMergeRecord(directory.ContactMergeRecord{
		MailboxEmail: mailbox,
		ActorEmail:   actor,
		PrimaryID:    snap.PrimaryID,
		SecondaryIDs: snap.SecondaryIDs,
		PrimaryName:  snap.PrimaryName,
		MergedCount:  len(snap.SecondaryIDs),
		SnapshotJSON: string(snapRaw),
		CreatedAt:    now,
		ExpiresAt:    now + int64(days)*86400,
	})
	if err != nil {
		s.logger.Warn(logging.Admin, "contact_dedup.history_save", logging.Fields{"mailbox": mailbox, "err": err.Error()})
		return 0
	}
	return id
}

func (s *Server) handleAdminScanContactDuplicates(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email       string  `json:"email"`
		CrossFolder bool    `json:"cross_folder"`
		Threshold   float64 `json:"threshold"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainReadUser(w, r, in.Email)
	if !ok {
		return
	}
	resp, err := s.execUserContactDedup(u, "scan", contactdedup.ScanOptions{
		CrossFolder: in.CrossFolder, Threshold: in.Threshold,
	}, nil)
	if err != nil {
		s.fail(w, "could not scan contacts", err, http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, resp.ResultJSON)
}

func (s *Server) handleAdminMergeContactDuplicates(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email        string            `json:"email"`
		PrimaryID    int64             `json:"primary_id"`
		SecondaryIDs []int64           `json:"secondary_ids"`
		Overrides    map[string]string `json:"overrides"`
		DryRun       bool              `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainWriteUser(w, r, in.Email)
	if !ok {
		return
	}
	resp, err := s.execUserContactDedup(u, "merge", contactdedup.MergeRequest{
		PrimaryID: in.PrimaryID, SecondaryIDs: in.SecondaryIDs, Overrides: in.Overrides, DryRun: in.DryRun,
	}, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var res contactdedup.MergeResult
	if err := json.Unmarshal(resp.ResultJSON, &res); err != nil {
		s.fail(w, "invalid merge response", err, http.StatusInternalServerError)
		return
	}
	if !in.DryRun && len(resp.SnapshotJSON) > 0 {
		cfg, cfgErr := s.effectiveContactDedupSettings()
		days := directory.DefaultContactDedupUndoDays
		if cfgErr == nil {
			days = cfg.UndoRetentionDays
		}
		res.HistoryID = s.saveAdminMergeHistory(u.Username, claimsOf(r).Login, resp.SnapshotJSON, days)
	}
	writeJSON(w, res)
}

func (s *Server) handleAdminBatchMergeContactDuplicates(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email         string   `json:"email"`
		CrossFolder   bool     `json:"cross_folder"`
		Threshold     float64  `json:"threshold"`
		MinConfidence float64  `json:"min_confidence"`
		ClusterIDs    []string `json:"cluster_ids"`
		DryRun        bool     `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainWriteUser(w, r, in.Email)
	if !ok {
		return
	}
	resp, err := s.execUserContactDedup(u, "batch_merge", contactdedup.BatchMergeRequest{
		CrossFolder: in.CrossFolder, Threshold: in.Threshold, MinConfidence: in.MinConfidence,
		ClusterIDs: in.ClusterIDs, DryRun: in.DryRun,
	}, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var res contactdedup.BatchMergeResult
	if err := json.Unmarshal(resp.ResultJSON, &res); err != nil {
		s.fail(w, "invalid batch merge response", err, http.StatusInternalServerError)
		return
	}
	s.recordBatchHistory(u.Username, claimsOf(r).Login, in.DryRun, &res, resp.SnapshotsJSON)
	writeJSON(w, res)
}

func (s *Server) recordBatchHistory(mailbox, actor string, dryRun bool, res *contactdedup.BatchMergeResult, snaps []contactdedup.UndoSnapshot) {
	if dryRun {
		return
	}
	days := directory.DefaultContactDedupUndoDays
	if cfg, err := s.effectiveContactDedupSettings(); err == nil {
		days = cfg.UndoRetentionDays
	}
	for i := range snaps {
		if raw, err := json.Marshal(snaps[i]); err == nil && i < len(res.Results) {
			res.Results[i].HistoryID = s.saveAdminMergeHistory(mailbox, actor, raw, days)
		}
	}
}

func (s *Server) handleAdminListContactMergeHistory(w http.ResponseWriter, r *http.Request) {
	u, ok := s.requireDomainReadUser(w, r, r.URL.Query().Get("email"))
	if !ok {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	rows, err := s.dir.ListContactMergeRecords(u.Username, limit)
	if err != nil {
		s.fail(w, "could not list merge history", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"email": u.Username, "history": rows})
}

func (s *Server) handleAdminUndoContactMerge(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email     string `json:"email"`
		HistoryID int64  `json:"history_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainWriteUser(w, r, in.Email)
	if !ok {
		return
	}
	rec, found, err := s.dir.GetContactMergeRecordForMailbox(in.HistoryID, u.Username)
	if err != nil {
		s.fail(w, "could not load merge record", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "merge record not found", http.StatusNotFound)
		return
	}
	if rec.Undone {
		http.Error(w, "merge already undone", http.StatusConflict)
		return
	}
	if _, err := s.execUserContactDedup(u, "undo", nil, json.RawMessage(rec.SnapshotJSON)); err != nil {
		s.fail(w, "could not undo merge", err, http.StatusInternalServerError)
		return
	}
	if _, err := s.dir.MarkContactMergeUndone(in.HistoryID, u.Username); err != nil {
		s.logger.Warn(logging.Admin, "contact_dedup.mark_undone", logging.Fields{"id": in.HistoryID, "err": err.Error()})
	}
	writeJSON(w, map[string]any{"ok": true, "history_id": in.HistoryID})
}

func (s *Server) handleAdminScanContactEnrichment(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email       string `json:"email"`
		AllowGAL    *bool  `json:"allow_gal"`
		AllowMail   *bool  `json:"allow_mail"`
		MaxMessages int    `json:"max_messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainReadUser(w, r, in.Email)
	if !ok {
		return
	}
	opt := contactdedup.EnrichScanOptions{
		AllowGAL:    orKeep(in.AllowGAL, true),
		AllowMail:   orKeep(in.AllowMail, true),
		MaxMessages: in.MaxMessages,
	}
	if opt.AllowGAL && s.isRemoteUser(u.Username) {
		opt.GALProfiles = s.remoteGALProfiles(u)
	}
	resp, err := s.execUserContactDedup(u, "enrich_scan", opt, nil)
	if err != nil {
		s.fail(w, "could not scan enrichment", err, http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, resp.ResultJSON)
}

func (s *Server) isRemoteUser(email string) bool {
	_, remote := s.remoteUserNode(email)
	return remote
}

func (s *Server) remoteGALProfiles(u directory.UserDetail) map[string]contactdedup.GALProfile {
	dirSrc, ok := s.dir.(contactdedup.DirectoryGALSource)
	if !ok {
		return nil
	}
	var propSrc contactdedup.UserPropsSource
	if ps, has := s.dir.(contactdedup.UserPropsSource); has {
		propSrc = ps
	}
	return contactdedup.BuildAllVisibleGALProfiles(u.Username, dirSrc, propSrc)
}

func (s *Server) handleAdminApplyContactEnrichment(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string                         `json:"email"`
		Items []contactdedup.EnrichApplyItem `json:"items"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	u, ok := s.requireDomainWriteUser(w, r, in.Email)
	if !ok {
		return
	}
	payload := map[string]any{"items": in.Items}
	resp, err := s.execUserContactDedup(u, "enrich_apply", payload, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeRawJSON(w, resp.ResultJSON)
}

func writeRawJSON(w http.ResponseWriter, raw json.RawMessage) {
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(raw); err != nil {
		return
	}
}
