package webmailapi

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
)

const (
	defaultCalAttachBytes    int64 = 25 << 20
	defaultCalAttachPerEvent int64 = 20
)

type calendarAttachDTO struct {
	ManagedID    string `json:"managedId"`
	Filename     string `json:"filename"`
	MimeType     string `json:"mimeType"`
	Size         int64  `json:"size"`
	RecurrenceID string `json:"recurrenceId,omitempty"`
}

type sizeLimitsProvider interface {
	GetSizeLimits() (directory.SizeLimits, bool, error)
}

func (s *Server) calAttachLimits() (maxBytes, maxCount int64) {
	maxBytes = defaultCalAttachBytes
	maxCount = defaultCalAttachPerEvent
	providers := []any{s.accounts, s.auth}
	for i := range providers {
		sp, ok := providers[i].(sizeLimitsProvider)
		if !ok {
			continue
		}
		if sl, found, err := sp.GetSizeLimits(); err == nil && found {
			if sl.DAVMaxAttachmentBytes > 0 {
				maxBytes = sl.DAVMaxAttachmentBytes
			}
			if sl.DAVMaxAttachmentsPerResource > 0 {
				maxCount = sl.DAVMaxAttachmentsPerResource
			}
		}
		break
	}
	return maxBytes, maxCount
}

func (s *Server) openEventAttachmentStore(w http.ResponseWriter, r *http.Request, need uint32) (string, *objectstore.Store, int64, bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("uid")), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid event id"})
		return "", nil, 0, false
	}
	mb, ok := s.openPIMStore(w, r, mapi.PrivateFIDCalendar, need)
	if !ok {
		return "", nil, 0, false
	}
	if !isCalendarEventObject(mb.st, id) {
		closeStore(mb.st)
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "event not found"})
		return "", nil, 0, false
	}
	return mb.user, mb.st, id, true
}

func isCalendarEventObject(st *objectstore.Store, id int64) bool {
	fid, err := st.MessageFolder(id)
	if err != nil {
		return false
	}
	if fid == int64(mapi.PrivateFIDCalendar) {
		return true
	}
	props, err := st.GetFolderProperties(fid, mapi.PrContainerClass)
	if err != nil {
		return false
	}
	return strings.EqualFold(propStr(props, mapi.PrContainerClass), mapi.ContainerClassAppointment)
}

func (s *Server) handleListCalendarAttachments(w http.ResponseWriter, r *http.Request) {
	user, st, id, ok := s.openEventAttachmentStore(w, r, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(st)

	items, err := st.ListCalendarAttachments(id)
	if err != nil {
		logError("calendar-attach-list", err, logging.Fields{"id": id, "user": user})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list attachments"})
		return
	}
	out := make([]calendarAttachDTO, 0, len(items))
	for i := range items {
		a := items[i]
		out = append(out, toCalendarAttachDTO(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"attachments": out})
}

func toCalendarAttachDTO(a objectstore.ManagedAttachmentInfo) calendarAttachDTO {
	return calendarAttachDTO{
		ManagedID:    a.ManagedID,
		Filename:     a.Filename,
		MimeType:     a.MimeType,
		Size:         a.Size,
		RecurrenceID: a.RecurrenceID,
	}
}

func (s *Server) handleUploadCalendarAttachment(w http.ResponseWriter, r *http.Request) {
	user, st, id, ok := s.openEventAttachmentStore(w, r, mapi.FrightsEditAny)
	if !ok {
		return
	}
	defer closeStore(st)

	maxBytes, maxCount := s.calAttachLimits()
	existing, err := st.ListCalendarAttachments(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not inspect attachments"})
		return
	}
	if int64(len(existing)) >= maxCount {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "maximum attachments per event exceeded"})
		return
	}
	filename, mimeType, data, rid, ok := s.readMultipartCalendarAttachment(w, r, maxBytes)
	if !ok {
		return
	}
	if mta.ScanStored(s.accounts, user, filename, data, time.Now().UTC()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "attachment rejected by antivirus scan"})
		return
	}
	info, cn, err := st.CreateManagedAttachment(id, filename, mimeType, rid, data)
	if err != nil || cn <= 0 {
		logError("calendar-attach-create", err, logging.Fields{"id": id, "cn": cn})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save attachment"})
		return
	}
	writeJSON(w, http.StatusCreated, toCalendarAttachDTO(info))
}

func (s *Server) readMultipartCalendarAttachment(w http.ResponseWriter, r *http.Request, maxBytes int64) (filename, mimeType string, data []byte, rid string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+(128<<10))
	// #nosec G120 -- request body is bounded by MaxBytesReader immediately above and by boundBody middleware
	if err := r.ParseMultipartForm(maxBytes); err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "attachment upload too large or invalid multipart form"})
		return "", "", nil, "", false
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "file field required"})
		return "", "", nil, "", false
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			logError("calendar-attach-close", cerr, logging.Fields{})
		}
	}()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not read uploaded file"})
		return "", "", nil, "", false
	}
	if int64(len(raw)) > maxBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "attachment exceeds maximum size"})
		return "", "", nil, "", false
	}
	filename = cleanCalendarAttachFilename(hdr.Filename)
	mimeType = cleanCalendarAttachMime(hdr.Header.Get("Content-Type"))
	rid = strings.TrimSpace(r.FormValue("recurrenceId"))
	return filename, mimeType, raw, rid, true
}

func cleanCalendarAttachFilename(raw string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	clean := strings.NewReplacer("\r", "", "\n", "", `"`, "", "\x00", "").Replace(base)
	if clean == "" || clean == "." || clean == ".." || clean == "/" {
		return "attachment.bin"
	}
	return clean
}

func cleanCalendarAttachMime(raw string) string {
	if raw == "" {
		return "application/octet-stream"
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil || mt == "" {
		return "application/octet-stream"
	}
	return mt
}

func (s *Server) handleDownloadCalendarAttachment(w http.ResponseWriter, r *http.Request) {
	user, st, id, ok := s.openEventAttachmentStore(w, r, mapi.FrightsReadAny)
	if !ok {
		return
	}
	defer closeStore(st)

	managedID := strings.TrimSpace(r.PathValue("managedId"))
	info, data, deletedMsg, found, err := st.FindManagedAttachment(managedID)
	if err != nil {
		logError("calendar-attach-get", err, logging.Fields{"id": id, "user": user, "managedId": managedID})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not load attachment"})
		return
	}
	if deletedMsg || !found || info.MessageID != id {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "attachment not found"})
		return
	}
	serveMime := safeCalendarAttachMime(data)
	fn := cleanCalendarAttachFilename(info.Filename)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", serveMime)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fn))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- calendar attachment download with safe MIME type, attachment disposition, and nosniff
	written, werr := w.Write(data)
	if werr != nil || written != len(data) {
		logError("calendar-attach-write", werr, logging.Fields{"id": id, "written": written})
	}
}

func safeCalendarAttachMime(data []byte) string {
	sniffed := http.DetectContentType(data)
	if sniffed == "application/pdf" {
		return "application/pdf"
	}
	if strings.HasPrefix(sniffed, "image/") && !strings.EqualFold(sniffed, "image/svg+xml") {
		return sniffed
	}
	return "application/octet-stream"
}

func (s *Server) handleDeleteCalendarAttachment(w http.ResponseWriter, r *http.Request) {
	user, st, id, ok := s.openEventAttachmentStore(w, r, mapi.FrightsEditAny)
	if !ok {
		return
	}
	defer closeStore(st)

	managedID := strings.TrimSpace(r.PathValue("managedId"))
	if cn, err := st.DeleteManagedAttachment(id, managedID); err != nil || cn <= 0 {
		if errors.Is(err, objectstore.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "attachment not found"})
			return
		}
		logError("calendar-attach-delete", err, logging.Fields{"id": id, "user": user, "managedId": managedID, "cn": cn})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not delete attachment"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
