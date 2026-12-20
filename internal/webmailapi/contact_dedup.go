package webmailapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hermex/internal/contactdedup"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
)

type contactDedupSettingsProvider interface {
	GetContactDedupSettings() (directory.ContactDedupSettings, bool, error)
}

type contactMergeHistoryStore interface {
	CreateContactMergeRecord(rec directory.ContactMergeRecord) (int64, error)
	ListContactMergeRecords(mailboxEmail string, limit int) ([]directory.ContactMergeRecord, error)
	GetContactMergeRecordForMailbox(id int64, mailboxEmail string) (directory.ContactMergeRecord, bool, error)
	MarkContactMergeUndone(id int64, mailboxEmail string) (bool, error)
}

func (s *Server) effectiveContactDedupSettings() directory.ContactDedupSettings {
	for _, src := range []any{s.accounts, s.auth} {
		p, ok := src.(contactDedupSettingsProvider)
		if !ok || p == nil {
			continue
		}
		cfg, found, err := p.GetContactDedupSettings()
		if err != nil {
			logError("contact-dedup-settings-read", err, logging.Fields{})
			return directory.DefaultContactDedupSettings()
		}
		if found {
			return cfg
		}
		return directory.DefaultContactDedupSettings()
	}
	return directory.DefaultContactDedupSettings()
}

func (s *Server) contactHistoryStore() contactMergeHistoryStore {
	for _, src := range []any{s.accounts, s.auth} {
		if st, ok := src.(contactMergeHistoryStore); ok && st != nil {
			return st
		}
	}
	return nil
}

func (s *Server) contactGALResolver() contactdedup.GALResolver {
	var dirSrc contactdedup.DirectoryGALSource
	var propSrc contactdedup.UserPropsSource
	for _, src := range []any{s.accounts, s.auth} {
		if dirSrc == nil {
			if g, ok := src.(contactdedup.DirectoryGALSource); ok && g != nil {
				dirSrc = g
			}
		}
		if propSrc == nil {
			if p, ok := src.(contactdedup.UserPropsSource); ok && p != nil {
				propSrc = p
			}
		}
	}
	if dirSrc == nil {
		return nil
	}
	return webmailGALResolver{dirSrc: dirSrc, propSrc: propSrc}
}

type webmailGALResolver struct {
	dirSrc  contactdedup.DirectoryGALSource
	propSrc contactdedup.UserPropsSource
}

func (r webmailGALResolver) LookupByEmails(caller string, emails []string) (map[string]contactdedup.GALProfile, error) {
	return contactdedup.BuildGALProfiles(caller, r.dirSrc, r.propSrc, emails), nil
}

func mailboxEmailOf(mb *mailboxCtx) string {
	if strings.TrimSpace(mb.owner) != "" {
		return strings.ToLower(strings.TrimSpace(mb.owner))
	}
	return strings.ToLower(strings.TrimSpace(mb.user))
}

func (s *Server) requireDedupEnabled(w http.ResponseWriter) (directory.ContactDedupSettings, bool) {
	cfg := s.effectiveContactDedupSettings()
	if !cfg.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "contact deduplication is disabled by policy"})
		return cfg, false
	}
	return cfg, true
}

func (s *Server) handleGetContactDedupSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.session(r); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, s.effectiveContactDedupSettings())
}

func (s *Server) handleScanContactDuplicates(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.requireDedupEnabled(w)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	var opt contactdedup.ScanOptions
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &opt); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
	}
	if !cfg.AllowCrossFolder {
		opt.CrossFolder = false
	}
	if opt.Threshold <= 0 {
		opt.Threshold = cfg.NameSimilarityThreshold
	}
	res, err := contactdedup.Scan(mb.st, opt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not scan contacts"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleMergeContactDuplicates(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.requireDedupEnabled(w)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsEditAny|mapi.FrightsDeleteAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	var req contactdedup.MergeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	res, snap, err := contactdedup.Merge(mb.st, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !req.DryRun {
		res.HistoryID = s.persistMergeHistory(mailboxEmailOf(mb), mb.user, snap, cfg.UndoRetentionDays)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBatchMergeContactDuplicates(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.requireDedupEnabled(w)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsEditAny|mapi.FrightsDeleteAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	var req contactdedup.BatchMergeRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
	}
	if !cfg.AllowCrossFolder {
		req.CrossFolder = false
	}
	if req.Threshold <= 0 {
		req.Threshold = cfg.NameSimilarityThreshold
	}
	res, snaps, err := contactdedup.BatchMerge(mb.st, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !req.DryRun {
		s.recordBatchDedupHistory(mailboxEmailOf(mb), mb.user, &res, snaps, cfg.UndoRetentionDays)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) recordBatchDedupHistory(mailbox, actor string, res *contactdedup.BatchMergeResult, snaps []contactdedup.UndoSnapshot, days int) {
	for i := range snaps {
		if i < len(res.Results) {
			res.Results[i].HistoryID = s.persistMergeHistory(mailbox, actor, snaps[i], days)
		}
	}
}

func (s *Server) persistMergeHistory(mailbox, actor string, snap contactdedup.UndoSnapshot, days int) int64 {
	hs := s.contactHistoryStore()
	if hs == nil {
		return 0
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		logError("contact-merge-snapshot-marshal", err, logging.Fields{"mailbox": mailbox})
		return 0
	}
	now := time.Now().Unix()
	if days <= 0 {
		days = directory.DefaultContactDedupUndoDays
	}
	id, err := hs.CreateContactMergeRecord(directory.ContactMergeRecord{
		MailboxEmail: mailbox,
		ActorEmail:   actor,
		PrimaryID:    snap.PrimaryID,
		SecondaryIDs: snap.SecondaryIDs,
		PrimaryName:  snap.PrimaryName,
		MergedCount:  len(snap.SecondaryIDs),
		SnapshotJSON: string(raw),
		CreatedAt:    now,
		ExpiresAt:    now + int64(days)*86400,
	})
	if err != nil {
		logError("contact-merge-history-save", err, logging.Fields{"mailbox": mailbox})
		return 0
	}
	return id
}

func (s *Server) handleListContactMergeHistory(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDedupEnabled(w); !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	hs := s.contactHistoryStore()
	if hs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"history": []directory.ContactMergeRecord{}})
		return
	}
	rows, err := hs.ListContactMergeRecords(mailboxEmailOf(mb), 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load history"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"history": rows})
}

func (s *Server) handleUndoContactMerge(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDedupEnabled(w); !ok {
		return
	}
	hid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || hid <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsEditAny|mapi.FrightsCreate)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	s.executeWebmailUndo(w, mb, hid)
}

func (s *Server) executeWebmailUndo(w http.ResponseWriter, mb *mailboxCtx, hid int64) {
	hs := s.contactHistoryStore()
	if hs == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "merge history unavailable"})
		return
	}
	mailbox := mailboxEmailOf(mb)
	rec, found, err := hs.GetContactMergeRecordForMailbox(hid, mailbox)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "merge record not found"})
		return
	}
	if rec.Undone {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "merge already undone"})
		return
	}
	var snap contactdedup.UndoSnapshot
	if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "invalid snapshot"})
		return
	}
	if err := contactdedup.Undo(mb.st, snap); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not undo merge"})
		return
	}
	if _, err := hs.MarkContactMergeUndone(hid, mailbox); err != nil {
		logError("contact-merge-mark-undone", err, logging.Fields{"id": hid, "mailbox": mailbox})
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleScanContactEnrichment(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.requireDedupEnabled(w)
	if !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	opt, ok := decodeEnrichScanOpt(w, r, cfg)
	if !ok {
		return
	}
	res, err := contactdedup.ScanEnrichment(mb.st, mailboxEmailOf(mb), s.contactGALResolver(), opt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not scan enrichment"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func decodeEnrichScanOpt(w http.ResponseWriter, r *http.Request, cfg directory.ContactDedupSettings) (contactdedup.EnrichScanOptions, bool) {
	opt := contactdedup.EnrichScanOptions{
		AllowGAL:    cfg.AllowGALEnrichment,
		AllowMail:   cfg.AllowMailEnrichment,
		MaxMessages: cfg.MaxMailScanMessages,
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &opt); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return opt, false
		}
	}
	opt.AllowGAL = opt.AllowGAL && cfg.AllowGALEnrichment
	opt.AllowMail = opt.AllowMail && cfg.AllowMailEnrichment
	if opt.MaxMessages <= 0 || opt.MaxMessages > cfg.MaxMailScanMessages {
		opt.MaxMessages = cfg.MaxMailScanMessages
	}
	return opt, true
}

func (s *Server) handleApplyContactEnrichment(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireDedupEnabled(w); !ok {
		return
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDContacts, mapi.FrightsEditAny)
	if !ok {
		return
	}
	defer closeStore(mb.st)

	var body struct {
		Items []contactdedup.EnrichApplyItem `json:"items"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	res, err := contactdedup.ApplyEnrichment(mb.st, body.Items)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
