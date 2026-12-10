package dav

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/oxcmail"
	"hermex/internal/serve"
)

func managedAttachmentURL(user, managedID string) string {
	if user == "" {
		return "/dav/attachments/" + managedID
	}
	return "/dav/attachments/" + user + "/" + managedID
}

func exportCalObjectForUser(st *objectstore.Store, fid, id int64, msg *oxcmail.Message, name, user string) ([]byte, error) {
	ics, err := exportCalObject(st, fid, msg, name)
	if err != nil || !eventsCollection(fid) || id <= 0 {
		return ics, err
	}
	return injectCalAttachments(st, id, ics, user)
}

func exportCalWithAttachments(st *objectstore.Store, fid, id int64, msg *oxcmail.Message, name, user string) (string, error) {
	ics, err := exportCalObjectForUser(st, fid, id, msg, name, user)
	if err != nil {
		return "", err
	}
	return string(ics), nil
}

func injectCalAttachments(st *objectstore.Store, id int64, ics []byte, user string) ([]byte, error) {
	list, err := st.ListCalendarAttachments(id)
	if err != nil || len(list) == 0 {
		return ics, err
	}
	lines := make([]oxcical.ManagedAttachLine, 0, len(list))
	for i := range list {
		a := list[i]
		lines = append(lines, oxcical.ManagedAttachLine{
			ManagedID:    a.ManagedID,
			Filename:     a.Filename,
			MimeType:     a.MimeType,
			Size:         a.Size,
			RecurrenceID: a.RecurrenceID,
			URL:          managedAttachmentURL(user, a.ManagedID),
		})
	}
	return oxcical.InjectManagedAttachments(ics, lines)
}

func (s *Server) validateIncomingManagedIDs(w http.ResponseWriter, st *objectstore.Store, existing objectstore.FolderObject, found bool, incoming []string) (map[string]bool, bool) {
	known := map[string]bool{}
	if found && existing.ID > 0 {
		list, err := st.ListCalendarAttachments(existing.ID)
		if err != nil {
			s.davError(w, err, http.StatusInternalServerError)
			return nil, false
		}
		for _, a := range list {
			known[a.ManagedID] = true
		}
	}
	for _, id := range incoming {
		if !known[id] {
			s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-managed-id-parameter")
			return nil, false
		}
	}
	return known, true
}

func reconcileRemovedManagedAttachments(st *objectstore.Store, msgID int64, existing map[string]bool, incoming []string) {
	kept := make(map[string]bool, len(incoming))
	for _, id := range incoming {
		kept[id] = true
	}
	for id := range existing {
		if kept[id] {
			continue
		}
		if _, err := st.DeleteManagedAttachment(msgID, id); err != nil && !errors.Is(err, objectstore.ErrNotFound) {
			return
		}
	}
}

func (s *Server) handleAttachmentPost(w http.ResponseWriter, r *http.Request, caller, mailbox string) {
	dp := classify(r.URL.Path)
	st, fid, name, ok := s.openObjectCollection(w, r, mailbox, calTarget, false)
	if !ok {
		return
	}
	defer s.closeStore(st)
	if !eventsCollection(fid) {
		http.Error(w, "managed attachments require a calendar collection", http.StatusMethodNotAllowed)
		return
	}
	obj, msg, ok := s.openManagedTarget(w, r, st, fid, name, caller, dp.user)
	if !ok {
		return
	}
	oldBody, err := exportCalWithAttachments(st, fid, obj.ID, msg, name, dp.user)
	if err != nil {
		oldBody = ""
	}
	s.dispatchAttachmentAction(w, r, st, fid, obj.ID, name, caller, dp.user, oldBody)
}

func (s *Server) openManagedTarget(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid int64, name, caller, owner string) (objectstore.FolderObject, *oxcmail.Message, bool) {
	obj, found, err := findObjectByName(st, fid, ".ics", name)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return objectstore.FolderObject{}, nil, false
	}
	if !found {
		http.Error(w, "not found", http.StatusNotFound)
		return objectstore.FolderObject{}, nil, false
	}
	if im := r.Header.Get("If-Match"); im != "" && im != etag(obj.ChangeNumber) {
		http.Error(w, "etag mismatch", http.StatusPreconditionFailed)
		return objectstore.FolderObject{}, nil, false
	}
	msg, err := st.OpenMessage(obj.ID)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return objectstore.FolderObject{}, nil, false
	}
	if !organizerPermittedForAttachment(msg, owner, caller) {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "organizer-allowed")
		return objectstore.FolderObject{}, nil, false
	}
	return obj, msg, true
}

func organizerPermittedForAttachment(msg *oxcmail.Message, owner, caller string) bool {
	if !msgIsScheduling(msg) {
		return true
	}
	raw, ok := msg.Props.Get(mapi.PrSentRepresentingSmtpAddress)
	if !ok {
		return true
	}
	org, isStr := raw.(string)
	if !isStr || strings.TrimSpace(org) == "" {
		return true
	}
	return strings.EqualFold(org, owner) || strings.EqualFold(org, caller)
}

func (s *Server) dispatchAttachmentAction(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody string) {
	action := strings.TrimSpace(r.URL.Query().Get("action"))
	switch action {
	case "attachment-add":
		s.handleAttachmentAdd(w, r, st, fid, msgID, name, caller, owner, oldBody)
	case "attachment-update":
		s.handleAttachmentUpdate(w, r, st, fid, msgID, name, caller, owner, oldBody)
	case "attachment-remove":
		s.handleAttachmentRemove(w, r, st, fid, msgID, name, caller, owner, oldBody)
	default:
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-action")
	}
}

func (s *Server) handleAttachmentAdd(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody string) {
	rid := strings.TrimSpace(r.URL.Query().Get("rid"))
	if rid != "" && !validRecurrenceIDParam(rid) {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-rid")
		return
	}
	existing, err := st.ListCalendarAttachments(msgID)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if int64(len(existing)) >= s.attachmentCountLimit() {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "max-attachments-per-resource")
		return
	}
	data, ok := s.readAttachmentUpload(w, r, owner, "")
	if !ok {
		return
	}
	filename := parseAttachFilename(r)
	mimeType := normalizeUploadedMime(r.Header.Get("Content-Type"))
	info, cn, err := st.CreateManagedAttachment(msgID, filename, mimeType, rid, data)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.finishAttachmentMutation(w, r, st, fid, msgID, name, caller, owner, oldBody, info.ManagedID, cn, http.StatusCreated)
}

func (s *Server) handleAttachmentUpdate(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody string) {
	mid := strings.TrimSpace(r.URL.Query().Get("managed-id"))
	if mid == "" {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-managed-id")
		return
	}
	data, ok := s.readAttachmentUpload(w, r, owner, mid)
	if !ok {
		return
	}
	filename := parseAttachFilename(r)
	mimeType := normalizeUploadedMime(r.Header.Get("Content-Type"))
	info, cn, err := st.UpdateManagedAttachment(msgID, mid, filename, mimeType, data)
	if errors.Is(err, objectstore.ErrNotFound) {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-managed-id")
		return
	}
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.finishAttachmentMutation(w, r, st, fid, msgID, name, caller, owner, oldBody, info.ManagedID, cn, http.StatusOK)
}

func (s *Server) handleAttachmentRemove(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody string) {
	mid := strings.TrimSpace(r.URL.Query().Get("managed-id"))
	if mid == "" {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-managed-id")
		return
	}
	cn, err := st.DeleteManagedAttachment(msgID, mid)
	if errors.Is(err, objectstore.ErrNotFound) {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "valid-managed-id")
		return
	}
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	s.finishAttachmentMutation(w, r, st, fid, msgID, name, caller, owner, oldBody, "", cn, http.StatusNoContent)
}

func (s *Server) readAttachmentUpload(w http.ResponseWriter, r *http.Request, owner, labelFallback string) ([]byte, bool) {
	limit := s.attachmentByteLimit()
	data, err := serve.ReadBody(r.Body, limit)
	if errors.Is(err, serve.ErrBodyTooLarge) {
		s.writeDAVError(w, http.StatusForbidden, nsCalDAV, "max-attachment-size")
		return nil, false
	}
	if err != nil {
		s.davError(w, err, http.StatusBadRequest)
		return nil, false
	}
	label := parseAttachFilename(r)
	if label == "" {
		label = labelFallback
	}
	if mta.ScanStored(s.accounts, owner, label, data, time.Now().UTC()) {
		http.Error(w, "attachment rejected by antivirus scan", http.StatusForbidden)
		return nil, false
	}
	return data, true
}

func (s *Server) finishAttachmentMutation(w http.ResponseWriter, r *http.Request, st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody, managedID string, cn uint64, defaultStatus int) {
	if managedID != "" {
		w.Header().Set("Cal-Managed-ID", managedID)
		w.Header().Set("Content-Location", managedAttachmentURL(owner, managedID))
	}
	w.Header().Set("ETag", etag(cn))
	newBody := s.scheduleManagedMutation(st, fid, msgID, name, caller, owner, oldBody)
	if !preferRepresentation(r) || newBody == "" {
		if managedID != "" && defaultStatus == http.StatusOK {
			defaultStatus = http.StatusNoContent
		}
		w.WriteHeader(defaultStatus)
		return
	}
	w.Header().Set("Preference-Applied", "return=representation")
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	status := defaultStatus
	if status == http.StatusNoContent {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	s.writeBody(w, []byte(newBody))
}

func (s *Server) scheduleManagedMutation(st *objectstore.Store, fid, msgID int64, name, caller, owner, oldBody string) string {
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return ""
	}
	newBody, err := exportCalWithAttachments(st, fid, msgID, msg, name, owner)
	if err != nil {
		return ""
	}
	if eventsCollection(fid) {
		s.scheduleOnChange(caller, oldBody, newBody, false)
	}
	return newBody
}

func preferRepresentation(r *http.Request) bool {
	for _, v := range r.Header.Values("Prefer") {
		if strings.Contains(strings.ToLower(v), "return=representation") {
			return true
		}
	}
	return false
}

func validRecurrenceIDParam(rid string) bool {
	if len(rid) == 8 {
		_, err := time.Parse("20060102", rid)
		return err == nil
	}
	if strings.HasSuffix(rid, "Z") {
		_, err := time.Parse("20060102T150405Z", rid)
		return err == nil
	}
	_, err := time.Parse("20060102T150405", rid)
	return err == nil
}

func parseAttachFilename(r *http.Request) string {
	if cd := strings.TrimSpace(r.Header.Get("Content-Disposition")); cd != "" {
		_, params, err := mime.ParseMediaType(cd)
		if err == nil && strings.TrimSpace(params["filename"]) != "" {
			clean := sanitizeFilename(params["filename"])
			if clean != "" {
				return clean
			}
		}
	}
	if qn := strings.TrimSpace(r.URL.Query().Get("filename")); qn != "" {
		if clean := sanitizeFilename(qn); clean != "" {
			return clean
		}
	}
	return "attachment.bin"
}

func sanitizeFilename(raw string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	clean := strings.NewReplacer("\r", "", "\n", "", `"`, "", "\x00", "").Replace(base)
	if clean == "." || clean == ".." || clean == "/" {
		return ""
	}
	return clean
}

func normalizeUploadedMime(raw string) string {
	if raw == "" {
		return "application/octet-stream"
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil || mt == "" {
		return "application/octet-stream"
	}
	return mt
}

func (s *Server) handleAttachmentDownload(w http.ResponseWriter, r *http.Request, caller, ownerUser, managedID string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st, ok := s.openReadableAttachmentStore(w, caller, ownerUser)
	if !ok {
		return
	}
	defer s.closeStore(st)

	info, data, deletedMsg, found, err := st.FindManagedAttachment(managedID)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return
	}
	if deletedMsg || !found {
		status := http.StatusNotFound
		msg := "not found"
		if deletedMsg {
			status = http.StatusGone
			msg = "gone"
		}
		http.Error(w, msg, status)
		return
	}
	if !canDownloadManagedAttachment(st, ownerUser, caller, info.MessageID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeAttachmentDownload(w, r, info, data, s)
}

func (s *Server) openReadableAttachmentStore(w http.ResponseWriter, caller, ownerUser string) (*objectstore.Store, bool) {
	mailbox, ok := s.accounts.Resolve(ownerUser)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return nil, false
	}
	if !strings.EqualFold(caller, ownerUser) {
		reach, err := directory.MayReach(s.accounts, caller, ownerUser)
		if err != nil || !reach {
			http.Error(w, "forbidden", http.StatusForbidden)
			return nil, false
		}
	}
	st, err := objectstore.OpenExisting(mailbox)
	if err != nil {
		s.davError(w, err, http.StatusInternalServerError)
		return nil, false
	}
	return st, true
}

func canDownloadManagedAttachment(st *objectstore.Store, ownerUser, caller string, msgID int64) bool {
	if strings.EqualFold(caller, ownerUser) {
		return true
	}
	if !canViewDAVObject(st, ownerUser, caller, msgID) {
		return false
	}
	if fid, err := st.MessageFolder(msgID); err == nil {
		if ok, herr := hasRights(st, fid, caller, mapi.FrightsReadAny); herr == nil && ok {
			return true
		}
	}
	msg, err := st.OpenMessage(msgID)
	if err != nil {
		return false
	}
	return isEventParticipant(msg, caller)
}

func isEventParticipant(msg *oxcmail.Message, caller string) bool {
	for i := range msg.Recipients {
		if raw, ok := msg.Recipients[i].Get(mapi.PrSmtpAddress); ok {
			if addr, isStr := raw.(string); isStr && strings.EqualFold(addr, caller) {
				return true
			}
		}
	}
	return false
}

func writeAttachmentDownload(w http.ResponseWriter, r *http.Request, info objectstore.ManagedAttachmentInfo, data []byte, s *Server) {
	serveMime := safeAttachmentContentType(data, info.MimeType)
	fn := sanitizeFilename(info.Filename)
	if fn == "" {
		fn = "attachment.bin"
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", serveMime)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fn))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	s.writeBody(w, data)
}

func safeAttachmentContentType(data []byte, declared string) string {
	sniffed := http.DetectContentType(data)
	switch {
	case sniffed == "application/pdf":
		return "application/pdf"
	case strings.HasPrefix(sniffed, "image/"):
		if strings.EqualFold(sniffed, "image/svg+xml") {
			return "application/octet-stream"
		}
		return sniffed
	case strings.EqualFold(declared, "application/pdf") && sniffed == "application/octet-stream":
		return "application/octet-stream"
	default:
		return "application/octet-stream"
	}
}
