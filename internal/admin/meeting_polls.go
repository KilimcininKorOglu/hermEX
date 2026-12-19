package admin

import (
	"encoding/json"
	"net/http"
	"strconv"

	"hermex/internal/directory"
	"hermex/internal/logging"
)

type meetingPollPatch struct {
	Enabled                *bool `json:"enabled"`
	AllowExternalVoters    *bool `json:"allow_external_voters"`
	AllowOpenVoting        *bool `json:"allow_open_voting"`
	AllowCalendarHolds     *bool `json:"allow_calendar_holds"`
	AllowAutoSchedule      *bool `json:"allow_auto_schedule"`
	MaxActivePollsPerUser  *int  `json:"max_active_polls_per_user"`
	MaxSlotsPerPoll        *int  `json:"max_slots_per_poll"`
	MaxParticipantsPerPoll *int  `json:"max_participants_per_poll"`
	DefaultExpiryDays      *int  `json:"default_expiry_days"`
}

func (s *Server) effectiveMeetingPollSettings() (directory.MeetingPollSettings, error) {
	st, found, err := s.dir.GetMeetingPollSettings()
	if err != nil {
		return directory.MeetingPollSettings{}, err
	}
	if !found {
		return directory.DefaultMeetingPollSettings(), nil
	}
	return st, nil
}

func mergeMeetingPollPatch(cur directory.MeetingPollSettings, p meetingPollPatch) directory.MeetingPollSettings {
	next := cur
	next.Enabled = orKeep(p.Enabled, cur.Enabled)
	next.AllowExternalVoters = orKeep(p.AllowExternalVoters, cur.AllowExternalVoters)
	next.AllowOpenVoting = orKeep(p.AllowOpenVoting, cur.AllowOpenVoting)
	next.AllowCalendarHolds = orKeep(p.AllowCalendarHolds, cur.AllowCalendarHolds)
	next.AllowAutoSchedule = orKeep(p.AllowAutoSchedule, cur.AllowAutoSchedule)
	next.MaxActivePollsPerUser = orKeep(p.MaxActivePollsPerUser, cur.MaxActivePollsPerUser)
	next.MaxSlotsPerPoll = orKeep(p.MaxSlotsPerPoll, cur.MaxSlotsPerPoll)
	next.MaxParticipantsPerPoll = orKeep(p.MaxParticipantsPerPoll, cur.MaxParticipantsPerPoll)
	next.DefaultExpiryDays = orKeep(p.DefaultExpiryDays, cur.DefaultExpiryDays)
	return next
}

func (s *Server) handleGetMeetingPollSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.effectiveMeetingPollSettings()
	if err != nil {
		s.fail(w, "could not read meeting poll settings", err, http.StatusInternalServerError)
		return
	}
	writeJSON(w, st)
}

func (s *Server) handleSetMeetingPollSettings(w http.ResponseWriter, r *http.Request) {
	var in meetingPollPatch
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	cur, err := s.effectiveMeetingPollSettings()
	if err != nil {
		s.fail(w, "could not read meeting poll settings", err, http.StatusInternalServerError)
		return
	}
	next := mergeMeetingPollPatch(cur, in)
	if err := directory.ValidateMeetingPollSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.dir.SetMeetingPollSettings(next); err != nil {
		s.fail(w, "could not save meeting poll settings", err, http.StatusInternalServerError)
		return
	}
	saved, err := s.effectiveMeetingPollSettings()
	if err != nil {
		s.fail(w, "could not read meeting poll settings", err, http.StatusInternalServerError)
		return
	}
	s.auditMeetingPollChange(r, claimsOf(r).Login, saved)
	writeJSON(w, saved)
}

func (s *Server) handleAdminListMeetingPolls(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	polls, err := s.dir.AdminListMeetingPolls(r.URL.Query().Get("organizer"), r.URL.Query().Get("status"), limit)
	if err != nil {
		s.fail(w, "could not list meeting polls", err, http.StatusInternalServerError)
		return
	}
	if polls == nil {
		polls = []directory.MeetingPoll{}
	}
	writeJSON(w, map[string]any{"polls": polls})
}

func (s *Server) auditMeetingPollChange(r *http.Request, actor string, st directory.MeetingPollSettings) {
	s.auditSettingChangeReq(r, actor, "meeting_poll_settings", logging.Fields{
		"enabled":                   st.Enabled,
		"allow_external_voters":     st.AllowExternalVoters,
		"allow_open_voting":         st.AllowOpenVoting,
		"allow_calendar_holds":      st.AllowCalendarHolds,
		"allow_auto_schedule":       st.AllowAutoSchedule,
		"max_active_polls_per_user": st.MaxActivePollsPerUser,
		"max_slots_per_poll":        st.MaxSlotsPerPoll,
		"max_participants_per_poll": st.MaxParticipantsPerPoll,
		"default_expiry_days":       st.DefaultExpiryDays,
	})
}

func (s *Server) fillMeetingPollSettings(data map[string]any, failed readFailures) {
	st, found, err := s.dir.GetMeetingPollSettings()
	if !s.noteRead(failed, "meetingPollSettings", "what.meetingPollSettings", err) {
		return
	}
	if !found {
		st = directory.DefaultMeetingPollSettings()
	}
	data["MeetingPollSettings"] = st
}

func meetingPollFromForm(r *http.Request) (directory.MeetingPollSettings, bool) {
	st := directory.MeetingPollSettings{
		Enabled:                r.PostFormValue("enabled") != "",
		AllowExternalVoters:    r.PostFormValue("allow_external_voters") != "",
		AllowOpenVoting:        r.PostFormValue("allow_open_voting") != "",
		AllowCalendarHolds:     r.PostFormValue("allow_calendar_holds") != "",
		AllowAutoSchedule:      r.PostFormValue("allow_auto_schedule") != "",
		MaxActivePollsPerUser:  formInt(r, "max_active_polls_per_user"),
		MaxSlotsPerPoll:        formInt(r, "max_slots_per_poll"),
		MaxParticipantsPerPoll: formInt(r, "max_participants_per_poll"),
		DefaultExpiryDays:      formInt(r, "default_expiry_days"),
	}
	if err := directory.ValidateMeetingPollSettings(st); err != nil {
		return directory.MeetingPollSettings{}, false
	}
	return st, true
}

func (s *Server) handleUISaveMeetingPollSettings(w http.ResponseWriter, r *http.Request) {
	cl, ok := s.uiAuthorized(w, r)
	if !ok {
		return
	}
	st, valid := meetingPollFromForm(r)
	if !valid {
		s.render(w, r, "meeting-polls-panel", s.limitsPageData(r, errorNotice("limits.meetingPollsInvalid")))
		return
	}
	if err := s.dir.SetMeetingPollSettings(st); err != nil {
		s.render(w, r, "meeting-polls-panel", s.limitsPageData(r, s.failNotice("limits.meetingPollsFailed", err)))
		return
	}
	s.auditMeetingPollChange(r, cl.Login, st)
	s.render(w, r, "meeting-polls-panel", s.limitsPageData(r, okNotice("limits.meetingPollsSaved")))
}
