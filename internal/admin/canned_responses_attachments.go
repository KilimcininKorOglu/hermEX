package admin

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
)

const maxCannedUploadRequestBytes = directory.MaxCannedAttachmentBytes + (1 << 20)

func parseCannedIDParam(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid "+name, http.StatusBadRequest)
		return 0, false
	}
	return id, true
}

func (s *Server) readUploadedCannedFile(w http.ResponseWriter, r *http.Request) (string, []byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCannedUploadRequestBytes)
	if err := r.ParseMultipartForm(maxCannedUploadRequestBytes); err != nil {
		return "", nil, fmt.Errorf("expected multipart file upload")
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		return "", nil, fmt.Errorf("missing file field")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, directory.MaxCannedAttachmentBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return "", nil, fmt.Errorf("could not read uploaded file")
	}
	if closeErr != nil {
		s.logErr("canned.attachment.close", closeErr)
	}
	if len(data) == 0 || len(data) > directory.MaxCannedAttachmentBytes {
		return "", nil, fmt.Errorf("attachment size must be between 1 and %d bytes", directory.MaxCannedAttachmentBytes)
	}
	return hdr.Filename, data, nil
}

func (s *Server) scanCannedAttachment(domainID int64, filename string, data []byte) bool {
	acc, ok := s.dir.(directory.Accounts)
	if !ok {
		return true
	}
	dd, found, err := s.dir.GetDomain(domainID)
	if err != nil || !found || dd.Name == "" {
		return true
	}
	return !mta.ScanStored(acc, "postmaster@"+dd.Name, filename, data, time.Now())
}

func writeCannedAttachmentDownload(w http.ResponseWriter, att directory.CannedResponseAttachment) {
	safeCT := directory.SniffCannedAttachmentType(att.Data)
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename})
	if disp == "" {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", safeCT)
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(att.Data); err != nil {
		return
	}
}

func (s *Server) handleAddDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, true)
	if !ok {
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	filename, data, err := s.readUploadedCannedFile(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.scanCannedAttachment(domainID, filename, data) {
		http.Error(w, "attachment blocked by antivirus scan", http.StatusUnprocessableEntity)
		return
	}
	att, err := s.dir.AddCannedResponseAttachment(domainID, cannedID, filename, data)
	if err != nil {
		writeCannedMutationError(w, s, err)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "canned.attachment.add", logging.Fields{"domain_id": domainID, "canned_id": cannedID, "att_id": att.ID, "filename": att.Filename})
	writeJSONStatus(w, http.StatusCreated, att)
}

func (s *Server) handleDownloadDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, false)
	if !ok {
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	attID, ok := parseCannedIDParam(w, r, "attID")
	if !ok {
		return
	}
	att, found, err := s.dir.GetCannedResponseAttachment(domainID, cannedID, attID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such attachment", http.StatusNotFound)
		return
	}
	writeCannedAttachmentDownload(w, att)
}

func (s *Server) handleDeleteDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	domainID, ok := s.parseDomainAccess(w, r, true)
	if !ok {
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	attID, ok := parseCannedIDParam(w, r, "attID")
	if !ok {
		return
	}
	deleted, err := s.dir.DeleteCannedResponseAttachment(domainID, cannedID, attID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !deleted {
		http.Error(w, "no such attachment", http.StatusNotFound)
		return
	}
	s.auditSettingChangeReq(r, claimsOf(r).Login, "canned.attachment.delete", logging.Fields{"domain_id": domainID, "canned_id": cannedID, "att_id": attID})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleUIAddDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	actor, domainID, ok := s.parseUIDomainWrite(w, r)
	if !ok {
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	filename, data, err := s.readUploadedCannedFile(w, r)
	var errMsg string
	if err != nil {
		errMsg = "domainDetail.cannedAttachmentInvalid"
	} else if !s.scanCannedAttachment(domainID, filename, data) {
		errMsg = "domainDetail.cannedAttachmentVirus"
	} else if att, aerr := s.dir.AddCannedResponseAttachment(domainID, cannedID, filename, data); aerr != nil {
		errMsg = s.notice("domainDetail.cannedAttachmentFailed", aerr)
	} else {
		s.auditSettingChangeReq(r, actor, "canned.attachment.add", logging.Fields{"domain_id": domainID, "canned_id": cannedID, "att_id": att.ID, "filename": att.Filename})
	}
	s.renderCannedPanel(w, r, domainID, errMsg)
}

func (s *Server) handleUIDownloadDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiClaims(r)
	if !ok {
		http.Error(w, "session expired", http.StatusUnauthorized)
		return
	}
	domainID, ok := parseCannedIDParam(w, r, "domainID")
	if !ok {
		return
	}
	if !domainReadAllowed(s.adminPerms(cl.UserID), domainID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	attID, ok := parseCannedIDParam(w, r, "attID")
	if !ok {
		return
	}
	att, found, err := s.dir.GetCannedResponseAttachment(domainID, cannedID, attID)
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no such attachment", http.StatusNotFound)
		return
	}
	writeCannedAttachmentDownload(w, att)
}

func (s *Server) handleUIDeleteDomainCannedAttachment(w http.ResponseWriter, r *http.Request) {
	actor, domainID, ok := s.parseUIDomainWrite(w, r)
	if !ok {
		return
	}
	cannedID, ok := parseCannedIDParam(w, r, "id")
	if !ok {
		return
	}
	attID, ok := parseCannedIDParam(w, r, "attID")
	if !ok {
		return
	}
	var errMsg string
	if deleted, derr := s.dir.DeleteCannedResponseAttachment(domainID, cannedID, attID); derr != nil {
		errMsg = s.notice("domainDetail.cannedAttachmentFailed", derr)
	} else if deleted {
		s.auditSettingChangeReq(r, actor, "canned.attachment.delete", logging.Fields{"domain_id": domainID, "canned_id": cannedID, "att_id": attID})
	}
	s.renderCannedPanel(w, r, domainID, errMsg)
}
