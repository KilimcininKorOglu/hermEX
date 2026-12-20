package admin

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"hermex/internal/objectstore"
)

// meetingPayload is the JSON shape of a mailbox's meeting-request handling
// configuration: accept conflict-free requests (the master), decline recurring or
// conflicting ones, whether answering a request also files it away, whether
// delivered cancellations are left for the user instead of applied, and partial
// recurring-series acceptance thresholds. Every field defaults to false/0.
type meetingPayload struct {
	AutoAccept                    bool  `json:"autoAccept"`
	DeclineRecurring              bool  `json:"declineRecurring"`
	DeclineConflict               bool  `json:"declineConflict"`
	RemoveRequestOnResponse       bool  `json:"removeRequestOnResponse"`
	LeaveCancellationsUnprocessed bool  `json:"leaveCancellationsUnprocessed"`
	AllowPartialSeriesAccept      bool  `json:"allowPartialSeriesAccept"`
	MaxConflictInstances          int32 `json:"maxConflictInstances"`
	MaxConflictPercent            int32 `json:"maxConflictPercent"`
	ConflictHorizonDays           int32 `json:"conflictHorizonDays"`
}

func validateMeetingPayload(in meetingPayload) string {
	if in.MaxConflictInstances < 0 {
		return "maxConflictInstances must be >= 0"
	}
	if in.MaxConflictPercent < 0 || in.MaxConflictPercent > 100 {
		return "maxConflictPercent must be between 0 and 100"
	}
	if in.ConflictHorizonDays < 0 || in.ConflictHorizonDays > objectstore.MaxConflictHorizonDays {
		return "conflictHorizonDays must be between 0 and 730"
	}
	return ""
}

// handleGetUserMeeting returns a user's automatic meeting-processing settings (system
// administrators only).
func (s *Server) handleGetUserMeeting(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	cfg, err := s.store.GetMeetingConfig(maildir)
	if err != nil {
		s.fail(w, "could not read meeting config", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, meetingPayload(cfg))
}

// handleSetUserMeeting replaces a user's automatic meeting-processing settings (system
// administrators only).
func (s *Server) handleSetUserMeeting(w http.ResponseWriter, r *http.Request) {
	maildir, ok := s.resolveMaildir(w, r)
	if !ok {
		return
	}
	var in meetingPayload
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if msg := validateMeetingPayload(in); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if err := s.store.SetMeetingConfig(maildir, objectstore.MeetingConfig(in)); err != nil {
		s.fail(w, "could not set meeting config", err, http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func parseFormInt32Bound(raw string, minVal, maxVal int32) (int32, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil || int32(n) < minVal || (maxVal > 0 && int32(n) > maxVal) {
		return 0, false
	}
	return int32(n), true
}

func parseUIMeetingConfig(r *http.Request) (objectstore.MeetingConfig, bool) {
	maxInst, ok1 := parseFormInt32Bound(r.PostFormValue("maxconflictinstances"), 0, 0)
	maxPct, ok2 := parseFormInt32Bound(r.PostFormValue("maxconflictpercent"), 0, 100)
	horizon, ok3 := parseFormInt32Bound(r.PostFormValue("conflicthorizondays"), 0, objectstore.MaxConflictHorizonDays)
	if !ok1 || !ok2 || !ok3 {
		return objectstore.MeetingConfig{}, false
	}
	return objectstore.MeetingConfig{
		AutoAccept:                    r.PostFormValue("autoaccept") != "",
		DeclineRecurring:              r.PostFormValue("declinerecurring") != "",
		DeclineConflict:               r.PostFormValue("declineconflict") != "",
		RemoveRequestOnResponse:       r.PostFormValue("removerequest") != "",
		LeaveCancellationsUnprocessed: r.PostFormValue("processcancellations") == "",
		AllowPartialSeriesAccept:      r.PostFormValue("allowpartialseriesaccept") != "",
		MaxConflictInstances:          maxInst,
		MaxConflictPercent:            maxPct,
		ConflictHorizonDays:           horizon,
	}, true
}

// handleUIUserMeeting saves the meeting-handling checkboxes from the detail form
// and returns the refreshed status panel.
func (s *Server) handleUIUserMeeting(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.uiAuthorized(w, r); !ok {
		return
	}
	u, ok, err := s.dir.GetUser(r.PathValue("email"))
	data := map[string]any{}
	switch {
	case err != nil:
		data["Error"] = s.notice(userUnread, err)
	case !ok:
		data["Error"] = "userDetail.noSuchUser"
	default:
		cfg, valid := parseUIMeetingConfig(r)
		if !valid {
			data["Error"] = "userDetail.invalidMeetingBounds"
		} else if err := s.store.SetMeetingConfig(u.Maildir, cfg); err != nil {
			data["Error"] = s.notice("userDetail.saveMeetingFailed", err)
		} else {
			data["Saved"] = true
		}
	}
	s.render(w, r, "user-status", data)
}
