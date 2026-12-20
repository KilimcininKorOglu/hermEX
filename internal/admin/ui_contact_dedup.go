package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/contactdedup"
	"hermex/internal/directory"
)

func (s *Server) canReadAnyContactDedup(userID int64) bool {
	all, doms := s.scopedReadDomains(userID)
	return all || len(doms) > 0
}

func (s *Server) canWriteAnyContactDedup(userID int64) bool {
	if s.isSystemAdmin(userID) {
		return true
	}
	perms := s.adminPerms(userID)
	domains, err := s.dir.ListDomains()
	if err != nil {
		return false
	}
	for i := range domains {
		if domainWriteAllowed(perms, domains[i].ID) {
			return true
		}
	}
	return false
}

func (s *Server) handleUIContactDedup(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapPage(s.canReadAnyContactDedup, w, r)
	if !ok {
		return
	}
	s.render(w, r, "contact_dedup.html", s.contactDedupPageData(r, cl, "", nil, nil, nil, panelNotice{}))
}

func (s *Server) contactDedupPageData(r *http.Request, cl claims, email string, scan *contactdedup.ScanResult, enrich *contactdedup.EnrichScanResult, history []directory.ContactMergeRecord, notice panelNotice) map[string]any {
	return map[string]any{
		"Nav":      "contactdedup",
		"CSRF":     csrfCookieValue(r),
		"CanWrite": s.canWriteAnyContactDedup(cl.UserID),
		"Email":    email,
		"Scan":     scan,
		"Enrich":   enrich,
		"History":  history,
		"Notice":   notice,
	}
}

func (s *Server) uiLookupUserForDedup(w http.ResponseWriter, r *http.Request, cl claims, write bool) (directory.UserDetail, bool) {
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	if email == "" {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, "", nil, nil, nil, errorNotice("contactDedup.emailRequired")))
		return directory.UserDetail{}, false
	}
	u, found, err := s.dir.GetUser(email)
	if err != nil || !found {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, email, nil, nil, nil, errorNotice("contactDedup.userNotFound")))
		return directory.UserDetail{}, false
	}
	perms := s.adminPerms(cl.UserID)
	allowed := domainReadAllowed(perms, u.DomainID)
	if write {
		allowed = domainWriteAllowed(perms, u.DomainID)
	}
	if !allowed {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, email, nil, nil, nil, errorNotice("contactDedup.forbidden")))
		return directory.UserDetail{}, false
	}
	return u, true
}

func (s *Server) handleUIContactDedupScan(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canReadAnyContactDedup, w, r)
	if !ok {
		return
	}
	u, ok := s.uiLookupUserForDedup(w, r, cl, false)
	if !ok {
		return
	}
	cross := r.PostFormValue("cross_folder") == "1"
	resp, err := s.execUserContactDedup(u, "scan", contactdedup.ScanOptions{CrossFolder: cross}, nil)
	if err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, s.failNotice("contactDedup.scanFailed", err)))
		return
	}
	var sr contactdedup.ScanResult
	if err := json.Unmarshal(resp.ResultJSON, &sr); err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, errorNotice("contactDedup.scanFailed")))
		return
	}
	hist, hErr := s.dir.ListContactMergeRecords(u.Username, 20)
	if hErr != nil {
		hist = nil
	}
	s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, &sr, nil, hist, okNotice("contactDedup.scanDone")))
}

func (s *Server) handleUIContactDedupBatchMerge(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyContactDedup, w, r)
	if !ok {
		return
	}
	u, ok := s.uiLookupUserForDedup(w, r, cl, true)
	if !ok {
		return
	}
	cross := r.PostFormValue("cross_folder") == "1"
	resp, err := s.execUserContactDedup(u, "batch_merge", contactdedup.BatchMergeRequest{CrossFolder: cross, MinConfidence: 0.90}, nil)
	if err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, s.failNotice("contactDedup.mergeFailed", err)))
		return
	}
	var res contactdedup.BatchMergeResult
	if err := json.Unmarshal(resp.ResultJSON, &res); err == nil {
		s.recordBatchHistory(u.Username, cl.Login, false, &res, resp.SnapshotsJSON)
	}
	hist, hErr := s.dir.ListContactMergeRecords(u.Username, 20)
	if hErr != nil {
		hist = nil
	}
	s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, hist, okNotice("contactDedup.mergeDone")))
}

func (s *Server) handleUIContactDedupUndo(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canWriteAnyContactDedup, w, r)
	if !ok {
		return
	}
	u, ok := s.uiLookupUserForDedup(w, r, cl, true)
	if !ok {
		return
	}
	hid, rec, valid := s.loadUndoableMergeRecord(w, r, cl, u.Username)
	if !valid {
		return
	}
	if err := s.runAndMarkUndo(u, hid, rec.SnapshotJSON); err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, s.failNotice("contactDedup.undoFailed", err)))
		return
	}
	hist, hErr := s.dir.ListContactMergeRecords(u.Username, 20)
	if hErr != nil {
		hist = nil
	}
	s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, hist, okNotice("contactDedup.undoDone")))
}

func (s *Server) loadUndoableMergeRecord(w http.ResponseWriter, r *http.Request, cl claims, user string) (int64, directory.ContactMergeRecord, bool) {
	hid, err := strconv.ParseInt(r.PostFormValue("history_id"), 10, 64)
	if err != nil || hid <= 0 {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, user, nil, nil, nil, errorNotice("contactDedup.undoFailed")))
		return 0, directory.ContactMergeRecord{}, false
	}
	rec, found, err := s.dir.GetContactMergeRecordForMailbox(hid, user)
	if err != nil || !found || rec.Undone {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, user, nil, nil, nil, errorNotice("contactDedup.undoFailed")))
		return 0, directory.ContactMergeRecord{}, false
	}
	return hid, rec, true
}

func (s *Server) runAndMarkUndo(u directory.UserDetail, hid int64, snapJSON string) error {
	if _, err := s.execUserContactDedup(u, "undo", nil, json.RawMessage(snapJSON)); err != nil {
		return err
	}
	_, err := s.dir.MarkContactMergeUndone(hid, u.Username)
	return err
}

func (s *Server) handleUIContactDedupEnrichScan(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiRequireCapAction(s.canReadAnyContactDedup, w, r)
	if !ok {
		return
	}
	u, ok := s.uiLookupUserForDedup(w, r, cl, false)
	if !ok {
		return
	}
	opt := contactdedup.EnrichScanOptions{AllowGAL: true, AllowMail: true}
	if s.isRemoteUser(u.Username) {
		opt.GALProfiles = s.remoteGALProfiles(u)
	}
	resp, err := s.execUserContactDedup(u, "enrich_scan", opt, nil)
	if err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, s.failNotice("contactDedup.enrichFailed", err)))
		return
	}
	var er contactdedup.EnrichScanResult
	if err := json.Unmarshal(resp.ResultJSON, &er); err != nil {
		s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, nil, nil, errorNotice("contactDedup.enrichFailed")))
		return
	}
	s.render(w, r, "contact-dedup-panel", s.contactDedupPageData(r, cl, u.Username, nil, &er, nil, okNotice("contactDedup.enrichDone")))
}
