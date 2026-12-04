package webmailapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type snoozedItemJSON struct {
	ID             string   `json:"id"`
	From           string   `json:"from"`
	FromName       string   `json:"fromName"`
	Subject        string   `json:"subject"`
	Preview        string   `json:"preview"`
	Date           string   `json:"date"`
	SnoozeUntil    string   `json:"snoozeUntil"`
	OrigFolder     string   `json:"origFolder"`
	Read           bool     `json:"read"`
	Starred        bool     `json:"starred"`
	HasAttachments bool     `json:"hasAttachments"`
	Size           int      `json:"size"`
	Labels         []string `json:"labels,omitempty"`
}

func (s *Server) handleListSnoozed(w http.ResponseWriter, r *http.Request) {
	mb, ok := s.openMailbox(w, r)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !mb.readAllowed(int64(mapi.PrivateFIDSnoozed)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	list, err := mb.st.ListSnoozedMessages()
	if err != nil {
		logError("list-snoozed", err, logging.Fields{})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "snoozed messages unavailable"})
		return
	}
	ids := make([]int64, 0, len(list))
	for i := range list {
		ids = append(ids, list[i].Info.ID)
	}
	labels, lerr := mb.st.CategoriesOf(ids)
	if lerr != nil {
		mb.st.LogSwallowedError("snoozed.labels", lerr)
	}
	items := make([]snoozedItemJSON, 0, len(list))
	for i := range list {
		it := list[i]
		untilStr := ""
		if !it.SnoozeUntil.IsZero() {
			untilStr = it.SnoozeUntil.UTC().Format(time.RFC3339)
		}
		items = append(items, snoozedItemJSON{
			ID:             messageID("snoozed", it.Info.UID),
			From:           it.Info.Sender,
			FromName:       it.Info.Sender,
			Subject:        it.Info.Subject,
			Preview:        it.Info.Preview,
			Date:           it.Info.InternalDate.UTC().Format(time.RFC3339),
			SnoozeUntil:    untilStr,
			OrigFolder:     slugOf(it.OrigFolderID),
			Read:           it.Info.Flags&objectstore.FlagSeen != 0,
			Starred:        it.Info.Flags&objectstore.FlagFlagged != 0,
			HasAttachments: it.Info.HasAttachments,
			Size:           int(it.Info.Size),
			Labels:         labels[it.Info.ID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"snoozed": items})
}

func validateSnoozeUntil(raw string, now time.Time) (time.Time, string) {
	when, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, "invalid snooze time"
	}
	when = when.UTC()
	if !when.After(now) {
		return time.Time{}, "snooze time must be in the future"
	}
	if when.After(now.Add(maxScheduleAhead)) {
		return time.Time{}, "snooze time cannot exceed 1 year"
	}
	return when, ""
}

func (s *Server) requireAuthSession(w http.ResponseWriter, r *http.Request) bool {
	sess, ok := s.session(r)
	if !ok || sess.Email == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	return true
}

func (s *Server) handleMailSnooze(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuthSession(w, r) {
		return
	}
	var req struct {
		ID    string `json:"id"`
		Until string `json:"until"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	when, badMsg := validateSnoozeUntil(req.Until, time.Now().UTC())
	if badMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": badMsg})
		return
	}
	mb, fid, uid, ok := s.locateMailbox(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if !mb.writeAllowed(int64(mapi.PrivateFIDSnoozed)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	res, err := mb.st.SnoozeMessage(fid, uid, when)
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "cannot snooze") || errors.Is(err, objectstore.ErrNotFound) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"id":          messageID("snoozed", res.Info.UID),
		"snoozeUntil": res.SnoozeUntil.UTC().Format(time.RFC3339),
		"origFolder":  slugOf(res.OrigFolderID),
	})
}

func (s *Server) performUnsnooze(w http.ResponseWriter, mb *mailboxCtx, msgUID uint32) {
	restored, dstFID, err := mb.st.UnsnoozeMessage(msgUID, false, time.Now().UTC())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, objectstore.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": "could not unsnooze message"})
		return
	}
	dstSlug := slugOf(dstFID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"id":     messageID(dstSlug, restored.UID),
		"folder": dstSlug,
	})
}

func (s *Server) handleMailUnsnooze(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuthSession(w, r) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	folder, uid, ok := parseMessageID(req.ID)
	if !ok || folder != "snoozed" || uid == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "snoozed message id required"})
		return
	}
	mb, fid, msgUID, ok := s.locateMailbox(w, r, req.ID, accessWrite)
	if !ok {
		return
	}
	defer closeStore(mb.st)
	if fid != int64(mapi.PrivateFIDSnoozed) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "snoozed message id required"})
		return
	}
	s.performUnsnooze(w, mb, msgUID)
}
