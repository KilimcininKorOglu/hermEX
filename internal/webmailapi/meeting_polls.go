package webmailapi

import (
	"fmt"
	"html"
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
)

type meetingPollStore interface {
	GetMeetingPollSettings() (directory.MeetingPollSettings, bool, error)
	CountOpenMeetingPollsForOrganizer(organizer string) (int, error)
	CreateMeetingPoll(p directory.MeetingPoll) (directory.MeetingPoll, error)
	SetMeetingPollSlotHoldID(slotID, holdEventID int64) error
	AddMeetingPollSlot(pollID, organizer string, startAt, endAt int64) (directory.MeetingPollSlot, error)
	GetMeetingPollForOrganizer(id, organizer string) (directory.MeetingPoll, bool, error)
	GetMeetingPollByToken(token string) (directory.MeetingPoll, bool, error)
	ListMeetingPollsForOrganizer(organizer string, limit int) ([]directory.MeetingPoll, error)
	UpsertOpenPollParticipant(pollID, email, name string) (directory.MeetingPollParticipant, error)
	SaveMeetingPollVotes(pollID string, participantID int64, votes map[int64]string) error
	FinalizeMeetingPoll(pollID, organizer string, slotID, finalEventID int64) (bool, error)
	SetMeetingPollFinalEventID(pollID string, finalEventID int64) error
	CancelMeetingPoll(pollID, organizer string) (bool, error)
	DeleteMeetingPoll(pollID, organizer string) error
}

type pollSlotInput struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type pollParticipantInput struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Required bool   `json:"required"`
}

type createMeetingPollReq struct {
	Title           string                 `json:"title"`
	Description     string                 `json:"description"`
	Location        string                 `json:"location"`
	DurationMinutes int                    `json:"durationMinutes"`
	Timezone        string                 `json:"timezone"`
	HoldSlots       bool                   `json:"holdSlots"`
	AutoSchedule    bool                   `json:"autoSchedule"`
	AllowOpenVoting bool                   `json:"allowOpenVoting"`
	SendEmails      bool                   `json:"sendEmails"`
	ExpiresAt       int64                  `json:"expiresAt"`
	Slots           []pollSlotInput        `json:"slots"`
	Participants    []pollParticipantInput `json:"participants"`
}

type voteMeetingPollReq struct {
	VoterToken string            `json:"voterToken"`
	Email      string            `json:"email"`
	Name       string            `json:"name"`
	Votes      map[string]string `json:"votes"`
}

type finalizePollReq struct {
	SlotID int64 `json:"slotId"`
}

type publicPollSlotView struct {
	ID            int64  `json:"id"`
	StartAt       int64  `json:"startAt"`
	EndAt         int64  `json:"endAt"`
	YesCount      int    `json:"yesCount"`
	IfNeededCount int    `json:"ifNeededCount"`
	NoCount       int    `json:"noCount"`
	MyVote        string `json:"myVote,omitempty"`
}

type publicPollView struct {
	ID              string               `json:"id"`
	Title           string               `json:"title"`
	Description     string               `json:"description"`
	Location        string               `json:"location"`
	DurationMinutes int                  `json:"durationMinutes"`
	Timezone        string               `json:"timezone"`
	Status          string               `json:"status"`
	AllowOpenVoting bool                 `json:"allowOpenVoting"`
	WinningSlotID   int64                `json:"winningSlotId"`
	ExpiresAt       int64                `json:"expiresAt"`
	OrganizerEmail  string               `json:"organizerEmail"`
	VoterEmail      string               `json:"voterEmail,omitempty"`
	VoterName       string               `json:"voterName,omitempty"`
	NeedsIdentity   bool                 `json:"needsIdentity"`
	Slots           []publicPollSlotView `json:"slots"`
}

func (s *Server) pollDB() (meetingPollStore, bool) {
	cands := []any{s.accounts, s.auth}
	for i := range cands {
		if ps, ok := cands[i].(meetingPollStore); ok && ps != nil {
			return ps, true
		}
	}
	return nil, false
}

func effectivePollSettings(store meetingPollStore) (directory.MeetingPollSettings, error) {
	st, found, err := store.GetMeetingPollSettings()
	if err != nil {
		return directory.MeetingPollSettings{}, err
	}
	if !found {
		return directory.DefaultMeetingPollSettings(), nil
	}
	return st, nil
}

func (s *Server) openPollWrite(w http.ResponseWriter, r *http.Request) (sessionClaims, meetingPollStore, directory.MeetingPollSettings, bool) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return sessionClaims{}, nil, directory.MeetingPollSettings{}, false
	}
	store, ok := s.pollDB()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "meeting polls unavailable"})
		return sessionClaims{}, nil, directory.MeetingPollSettings{}, false
	}
	st, err := effectivePollSettings(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read policy"})
		return sessionClaims{}, nil, directory.MeetingPollSettings{}, false
	}
	if !st.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "meeting polls disabled by policy"})
		return sessionClaims{}, nil, directory.MeetingPollSettings{}, false
	}
	return c, store, st, true
}

func (s *Server) handleListMeetingPolls(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.pollDB()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"polls": []directory.MeetingPoll{}, "enabled": false})
		return
	}
	st, err := effectivePollSettings(store)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read policy"})
		return
	}
	polls, err := store.ListMeetingPollsForOrganizer(c.Email, 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not list polls"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"polls":               polls,
		"enabled":             st.Enabled,
		"allowExternalVoters": st.AllowExternalVoters,
		"allowOpenVoting":     st.AllowOpenVoting,
		"allowCalendarHolds":  st.AllowCalendarHolds,
		"allowAutoSchedule":   st.AllowAutoSchedule,
	})
}

func (s *Server) handleCreateMeetingPoll(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openPollWrite(w, r)
	if !ok {
		return
	}
	var req createMeetingPollReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if !s.allowAnotherPoll(w, store, c.Email, st.MaxActivePollsPerUser) {
		return
	}
	poll, valid := s.buildMeetingPoll(w, c.Email, st, req)
	if !valid {
		return
	}
	created, err := store.CreateMeetingPoll(poll)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not create poll"})
		return
	}
	s.postCreatePollHooks(c, store, st, &created, req.SendEmails)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) allowAnotherPoll(w http.ResponseWriter, store meetingPollStore, org string, maxActive int) bool {
	cnt, err := store.CountOpenMeetingPollsForOrganizer(org)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not check poll limit"})
		return false
	}
	if cnt >= maxActive {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "active meeting poll limit reached"})
		return false
	}
	return true
}

func (s *Server) postCreatePollHooks(c sessionClaims, store meetingPollStore, st directory.MeetingPollSettings, created *directory.MeetingPoll, sendEmails bool) {
	if created.HoldSlots && st.AllowCalendarHolds {
		s.createPollCalendarHolds(c.Mailbox, store, created)
	}
	if sendEmails && len(created.Participants) > 0 {
		s.sendMeetingPollInvites(c.Email, c.Mailbox, *created)
	}
}

func (s *Server) buildMeetingPoll(w http.ResponseWriter, org string, st directory.MeetingPollSettings, req createMeetingPollReq) (directory.MeetingPoll, bool) {
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "title is required"})
		return directory.MeetingPoll{}, false
	}
	slots, ok := parsePollSlots(w, req.Slots, st.MaxSlotsPerPoll)
	if !ok {
		return directory.MeetingPoll{}, false
	}
	parts, ok := s.parsePollParticipants(w, req.Participants, st)
	if !ok {
		return directory.MeetingPoll{}, false
	}
	dur, exp, ok := parsePollDurationAndExpiry(w, req.DurationMinutes, req.ExpiresAt, st.DefaultExpiryDays)
	if !ok {
		return directory.MeetingPoll{}, false
	}
	return directory.MeetingPoll{
		OrganizerEmail: org, Title: title, Description: strings.TrimSpace(req.Description),
		Location: strings.TrimSpace(req.Location), DurationMinutes: dur,
		Timezone: normalizePollTimezone(req.Timezone), HoldSlots: req.HoldSlots && st.AllowCalendarHolds,
		AutoSchedule: req.AutoSchedule && st.AllowAutoSchedule, AllowOpenVoting: req.AllowOpenVoting && st.AllowOpenVoting,
		ExpiresAt: exp, Slots: slots, Participants: parts,
	}, true
}

func parsePollDurationAndExpiry(w http.ResponseWriter, rawDur int, rawExp int64, defaultDays int) (int, int64, bool) {
	dur := rawDur
	if dur <= 0 {
		dur = directory.DefaultPollDurationMinute
	}
	if dur < 5 || dur > 480 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duration must be 5..480 minutes"})
		return 0, 0, false
	}
	exp := rawExp
	if exp <= 0 {
		exp = time.Now().Add(time.Duration(defaultDays) * 24 * time.Hour).Unix()
	}
	return dur, exp, true
}

func parsePollSlots(w http.ResponseWriter, raw []pollSlotInput, maxSlots int) ([]directory.MeetingPollSlot, bool) {
	if len(raw) < 2 || len(raw) > maxSlots {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("provide between 2 and %d time slots", maxSlots)})
		return nil, false
	}
	out := make([]directory.MeetingPollSlot, 0, len(raw))
	seen := map[string]bool{}
	for i := range raw {
		st, err1 := time.Parse(time.RFC3339, strings.TrimSpace(raw[i].Start))
		en, err2 := time.Parse(time.RFC3339, strings.TrimSpace(raw[i].End))
		if err1 != nil || err2 != nil || !en.After(st) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid slot start/end time"})
			return nil, false
		}
		key := strconv.FormatInt(st.Unix(), 10) + ":" + strconv.FormatInt(en.Unix(), 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, directory.MeetingPollSlot{StartAt: st.Unix(), EndAt: en.Unix()})
	}
	if len(out) < 2 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least 2 distinct time slots required"})
		return nil, false
	}
	return out, true
}

func (s *Server) parsePollParticipants(w http.ResponseWriter, raw []pollParticipantInput, st directory.MeetingPollSettings) ([]directory.MeetingPollParticipant, bool) {
	if len(raw) > st.MaxParticipantsPerPoll {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "participant count exceeds policy limit"})
		return nil, false
	}
	out := make([]directory.MeetingPollParticipant, 0, len(raw))
	seen := map[string]bool{}
	for i := range raw {
		parsed, err := mail.ParseAddress(strings.TrimSpace(raw[i].Email))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid participant email"})
			return nil, false
		}
		addr := strings.ToLower(parsed.Address)
		if seen[addr] {
			continue
		}
		if !s.voterDomainAllowed(st, addr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "external voters are disabled by policy"})
			return nil, false
		}
		seen[addr] = true
		out = append(out, directory.MeetingPollParticipant{
			Email: addr, Name: strings.TrimSpace(raw[i].Name), Required: raw[i].Required,
		})
	}
	return out, true
}

func (s *Server) voterDomainAllowed(st directory.MeetingPollSettings, email string) bool {
	if st.AllowExternalVoters {
		return true
	}
	ld, ok := s.localDomainChecker()
	if !ok {
		return true
	}
	idx := strings.LastIndexByte(email, '@')
	if idx < 0 {
		return false
	}
	local, err := ld.IsLocalDomain(email[idx+1:])
	return err == nil && local
}

func normalizePollTimezone(tz string) string {
	t := strings.TrimSpace(tz)
	if t == "" {
		return "UTC"
	}
	if _, err := time.LoadLocation(t); err != nil {
		return "UTC"
	}
	return t
}

func (s *Server) handleGetMeetingPoll(w http.ResponseWriter, r *http.Request) {
	c, ok := s.session(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	store, ok := s.pollDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	poll, found, err := store.GetMeetingPollForOrganizer(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	writeJSON(w, http.StatusOK, poll)
}

func (s *Server) handleAddMeetingPollSlot(w http.ResponseWriter, r *http.Request) {
	c, store, st, ok := s.openPollWrite(w, r)
	if !ok {
		return
	}
	poll, found, err := store.GetMeetingPollForOrganizer(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	if len(poll.Slots) >= st.MaxSlotsPerPoll {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "slot limit reached"})
		return
	}
	startUnix, endUnix, ok := decodeOnePollSlot(w, r)
	if !ok {
		return
	}
	slot, err := store.AddMeetingPollSlot(poll.ID, c.Email, startUnix, endUnix)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "could not add slot"})
		return
	}
	if poll.HoldSlots && st.AllowCalendarHolds {
		s.createOneHoldEvent(c.Mailbox, store, poll, &slot)
	}
	writeJSON(w, http.StatusCreated, slot)
}

func decodeOnePollSlot(w http.ResponseWriter, r *http.Request) (int64, int64, bool) {
	var in pollSlotInput
	if err := decodeJSON(r, &in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return 0, 0, false
	}
	startT, err1 := time.Parse(time.RFC3339, strings.TrimSpace(in.Start))
	endT, err2 := time.Parse(time.RFC3339, strings.TrimSpace(in.End))
	if err1 != nil || err2 != nil || !endT.After(startT) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid slot start/end time"})
		return 0, 0, false
	}
	return startT.Unix(), endT.Unix(), true
}

func (s *Server) handleFinalizeMeetingPoll(w http.ResponseWriter, r *http.Request) {
	c, store, _, ok := s.openPollWrite(w, r)
	if !ok {
		return
	}
	var req finalizePollReq
	if err := decodeJSON(r, &req); err != nil || req.SlotID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slotId is required"})
		return
	}
	poll, found, err := store.GetMeetingPollForOrganizer(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	eventID, status, msg := s.finalizePollWithSlot(store, poll, req.SlotID, c.Mailbox)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": directory.MeetingPollFinalized, "eventId": eventID})
}

func (s *Server) handleCancelMeetingPoll(w http.ResponseWriter, r *http.Request) {
	c, store, _, ok := s.openPollWrite(w, r)
	if !ok {
		return
	}
	poll, found, err := store.GetMeetingPollForOrganizer(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	changed, err := store.CancelMeetingPoll(poll.ID, c.Email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not cancel poll"})
		return
	}
	if !changed {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "poll is not open"})
		return
	}
	removePollCalendarHolds(c.Mailbox, poll.Slots)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteMeetingPoll(w http.ResponseWriter, r *http.Request) {
	c, store, _, ok := s.openPollWrite(w, r)
	if !ok {
		return
	}
	poll, found, err := store.GetMeetingPollForOrganizer(r.PathValue("id"), c.Email)
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	if err := store.DeleteMeetingPoll(poll.ID, c.Email); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	removePollCalendarHolds(c.Mailbox, poll.Slots)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetPublicPoll(w http.ResponseWriter, r *http.Request) {
	store, ok := s.pollDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	st, err := effectivePollSettings(store)
	if err != nil || !st.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll unavailable"})
		return
	}
	poll, found, err := store.GetMeetingPollByToken(r.PathValue("token"))
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return
	}
	voter, hasVoter := s.resolvePollViewer(r, poll)
	if !hasVoter && (!st.AllowOpenVoting || !poll.AllowOpenVoting) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "personal voting token required"})
		return
	}
	writeJSON(w, http.StatusOK, buildPublicPollView(poll, st, voter, hasVoter))
}

func (s *Server) resolvePollViewer(r *http.Request, poll directory.MeetingPoll) (directory.MeetingPollParticipant, bool) {
	pTok := strings.TrimSpace(r.URL.Query().Get("p"))
	if pTok != "" {
		for i := range poll.Participants {
			if poll.Participants[i].VoterToken == pTok {
				return poll.Participants[i], true
			}
		}
	}
	if c, ok := s.session(r); ok {
		for i := range poll.Participants {
			if strings.EqualFold(poll.Participants[i].Email, c.Email) {
				return poll.Participants[i], true
			}
		}
	}
	return directory.MeetingPollParticipant{}, false
}

func buildPublicPollView(poll directory.MeetingPoll, st directory.MeetingPollSettings, voter directory.MeetingPollParticipant, hasVoter bool) publicPollView {
	slots := make([]publicPollSlotView, 0, len(poll.Slots))
	for i := range poll.Slots {
		sl := poll.Slots[i]
		yes, maybe, no := countSlotVotes(poll.Votes, sl.ID)
		myVote := ""
		if hasVoter {
			myVote = voteForParticipant(poll.Votes, sl.ID, voter.ID)
		}
		slots = append(slots, publicPollSlotView{
			ID: sl.ID, StartAt: sl.StartAt, EndAt: sl.EndAt,
			YesCount: yes, IfNeededCount: maybe, NoCount: no, MyVote: myVote,
		})
	}
	status := poll.Status
	if status == directory.MeetingPollOpen && poll.ExpiresAt > 0 && time.Now().Unix() >= poll.ExpiresAt {
		status = "expired"
	}
	return publicPollView{
		ID: poll.ID, Title: poll.Title, Description: poll.Description, Location: poll.Location,
		DurationMinutes: poll.DurationMinutes, Timezone: poll.Timezone, Status: status,
		AllowOpenVoting: st.AllowOpenVoting && poll.AllowOpenVoting,
		WinningSlotID:   poll.WinningSlotID, ExpiresAt: poll.ExpiresAt,
		OrganizerEmail: poll.OrganizerEmail, VoterEmail: voter.Email, VoterName: voter.Name,
		NeedsIdentity: !hasVoter, Slots: slots,
	}
}

func countSlotVotes(votes []directory.MeetingPollVote, slotID int64) (yes, maybe, no int) {
	for i := range votes {
		if votes[i].SlotID != slotID {
			continue
		}
		switch votes[i].Vote {
		case directory.PollVoteYes:
			yes++
		case directory.PollVoteIfNeeded:
			maybe++
		case directory.PollVoteNo:
			no++
		}
	}
	return yes, maybe, no
}

func voteForParticipant(votes []directory.MeetingPollVote, slotID, participantID int64) string {
	for i := range votes {
		if votes[i].SlotID == slotID && votes[i].ParticipantID == participantID {
			return votes[i].Vote
		}
	}
	return ""
}

func (s *Server) handleSubmitPublicPollVote(w http.ResponseWriter, r *http.Request) {
	store, st, poll, ok := s.loadOpenPublicPollForVote(w, r)
	if !ok {
		return
	}
	var req voteMeetingPollReq
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	voter, status, msg := s.resolveOrCreateVoter(r, store, st, poll, req)
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	parsedVotes, ok := parseVoteMap(poll, req.Votes)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vote payload"})
		return
	}
	if err := store.SaveMeetingPollVotes(poll.ID, voter.ID, parsedVotes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not save votes"})
		return
	}
	autoScheduled := s.maybeAutoSchedulePoll(store, st, poll.ID, poll.OrganizerEmail)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "autoScheduled": autoScheduled})
}

func (s *Server) loadOpenPublicPollForVote(w http.ResponseWriter, r *http.Request) (meetingPollStore, directory.MeetingPollSettings, directory.MeetingPoll, bool) {
	store, ok := s.pollDB()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return nil, directory.MeetingPollSettings{}, directory.MeetingPoll{}, false
	}
	st, err := effectivePollSettings(store)
	if err != nil || !st.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "meeting polls disabled"})
		return nil, directory.MeetingPollSettings{}, directory.MeetingPoll{}, false
	}
	poll, found, err := store.GetMeetingPollByToken(r.PathValue("token"))
	if err != nil || !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "poll not found"})
		return nil, directory.MeetingPollSettings{}, directory.MeetingPoll{}, false
	}
	if poll.Status != directory.MeetingPollOpen || (poll.ExpiresAt > 0 && time.Now().Unix() >= poll.ExpiresAt) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "poll is closed or expired"})
		return nil, directory.MeetingPollSettings{}, directory.MeetingPoll{}, false
	}
	return store, st, poll, true
}

func (s *Server) resolveOrCreateVoter(r *http.Request, store meetingPollStore, st directory.MeetingPollSettings, poll directory.MeetingPoll, req voteMeetingPollReq) (directory.MeetingPollParticipant, int, string) {
	if tok := strings.TrimSpace(req.VoterToken); tok != "" {
		for i := range poll.Participants {
			if poll.Participants[i].VoterToken == tok {
				return poll.Participants[i], 0, ""
			}
		}
		return directory.MeetingPollParticipant{}, http.StatusForbidden, "invalid voter token"
	}
	if voter, ok := s.resolvePollViewer(r, poll); ok {
		return voter, 0, ""
	}
	if !st.AllowOpenVoting || !poll.AllowOpenVoting {
		return directory.MeetingPollParticipant{}, http.StatusForbidden, "open voting is disabled for this poll"
	}
	return s.createOpenVoter(store, st, poll, req.Email, req.Name)
}

func (s *Server) createOpenVoter(store meetingPollStore, st directory.MeetingPollSettings, poll directory.MeetingPoll, rawEmail, name string) (directory.MeetingPollParticipant, int, string) {
	if len(poll.Participants) >= st.MaxParticipantsPerPoll {
		return directory.MeetingPollParticipant{}, http.StatusConflict, "participant limit reached"
	}
	parsed, err := mail.ParseAddress(strings.TrimSpace(rawEmail))
	if err != nil {
		return directory.MeetingPollParticipant{}, http.StatusBadRequest, "valid email required"
	}
	addr := strings.ToLower(parsed.Address)
	if !s.voterDomainAllowed(st, addr) {
		return directory.MeetingPollParticipant{}, http.StatusForbidden, "external voters are disabled by policy"
	}
	pt, err := store.UpsertOpenPollParticipant(poll.ID, addr, name)
	if err != nil {
		return directory.MeetingPollParticipant{}, http.StatusInternalServerError, "could not register voter"
	}
	return pt, 0, ""
}

func parseVoteMap(poll directory.MeetingPoll, raw map[string]string) (map[int64]string, bool) {
	validSlots := make(map[int64]bool, len(poll.Slots))
	for i := range poll.Slots {
		validSlots[poll.Slots[i].ID] = true
	}
	out := make(map[int64]string, len(raw))
	for k, v := range raw {
		sid, err := strconv.ParseInt(strings.TrimSpace(k), 10, 64)
		vote := strings.ToLower(strings.TrimSpace(v))
		if err != nil || !validSlots[sid] || !directory.ValidPollVote(vote) {
			return nil, false
		}
		out[sid] = vote
	}
	return out, len(out) > 0
}

func (s *Server) maybeAutoSchedulePoll(store meetingPollStore, st directory.MeetingPollSettings, pollID, organizer string) bool {
	if !st.AllowAutoSchedule {
		return false
	}
	poll, found, err := store.GetMeetingPollForOrganizer(pollID, organizer)
	if err != nil || !found || !poll.AutoSchedule || poll.Status != directory.MeetingPollOpen {
		return false
	}
	slotID := findConsensusSlot(poll)
	if slotID == 0 {
		return false
	}
	mbox, ok := s.accounts.Resolve(organizer)
	if !ok {
		return false
	}
	_, status, msg := s.finalizePollWithSlot(store, poll, slotID, mbox)
	if status != 0 {
		logError("poll-auto-schedule", fmt.Errorf("%s", msg), logging.Fields{"poll": pollID})
		return false
	}
	return true
}

func findConsensusSlot(poll directory.MeetingPoll) int64 {
	var reqIDs []int64
	for i := range poll.Participants {
		if poll.Participants[i].Required {
			reqIDs = append(reqIDs, poll.Participants[i].ID)
		}
	}
	if len(reqIDs) == 0 {
		return 0
	}
	for i := range poll.Slots {
		if allVotedYes(poll.Votes, poll.Slots[i].ID, reqIDs) {
			return poll.Slots[i].ID
		}
	}
	return 0
}

func allVotedYes(votes []directory.MeetingPollVote, slotID int64, reqIDs []int64) bool {
	for i := range reqIDs {
		if voteForParticipant(votes, slotID, reqIDs[i]) != directory.PollVoteYes {
			return false
		}
	}
	return true
}

func (s *Server) finalizePollWithSlot(store meetingPollStore, poll directory.MeetingPoll, slotID int64, organizerMbox string) (int64, int, string) {
	slot, ok := findPollSlot(poll.Slots, slotID)
	if !ok {
		return 0, http.StatusNotFound, "slot not found"
	}
	changed, err := store.FinalizeMeetingPoll(poll.ID, poll.OrganizerEmail, slotID, 0)
	if err != nil {
		return 0, http.StatusInternalServerError, "could not finalize poll"
	}
	if !changed {
		return 0, http.StatusConflict, "poll is already finalized or canceled"
	}
	removePollCalendarHolds(organizerMbox, poll.Slots)
	evID := s.createFinalMeetingEvent(organizerMbox, poll, slot)
	if evID > 0 {
		if uErr := store.SetMeetingPollFinalEventID(poll.ID, evID); uErr != nil {
			logError("poll-final-event-save", uErr, logging.Fields{"poll": poll.ID})
		}
	}
	return evID, 0, ""
}

func findPollSlot(slots []directory.MeetingPollSlot, id int64) (directory.MeetingPollSlot, bool) {
	for i := range slots {
		if slots[i].ID == id {
			return slots[i], true
		}
	}
	return directory.MeetingPollSlot{}, false
}

func (s *Server) createPollCalendarHolds(mboxPath string, store meetingPollStore, poll *directory.MeetingPoll) {
	for i := range poll.Slots {
		s.createOneHoldEvent(mboxPath, store, *poll, &poll.Slots[i])
	}
}

func (s *Server) createOneHoldEvent(mboxPath string, store meetingPollStore, poll directory.MeetingPoll, slot *directory.MeetingPollSlot) {
	st, err := objectstore.OpenExisting(mboxPath)
	if err != nil {
		return
	}
	defer closeStore(st)
	tentative := int(mapi.BusyTentative)
	ev := eventJSON{
		Summary:     "Hold: " + poll.Title,
		Description: poll.Description,
		Location:    poll.Location,
		Start:       time.Unix(slot.StartAt, 0).UTC().Format(time.RFC3339),
		End:         time.Unix(slot.EndAt, 0).UTC().Format(time.RFC3339),
		Timezone:    poll.Timezone,
		BusyStatus:  &tentative,
	}
	id, err := storeEvent(st, ev, mapi.PrivateFIDCalendar, "")
	if err != nil {
		logError("poll-hold-create", err, logging.Fields{"poll": poll.ID})
		return
	}
	slot.HoldEventID = id
	if hErr := store.SetMeetingPollSlotHoldID(slot.ID, id); hErr != nil {
		logError("poll-hold-save", hErr, logging.Fields{"poll": poll.ID})
	}
}

func removePollCalendarHolds(mboxPath string, slots []directory.MeetingPollSlot) {
	st, err := objectstore.OpenExisting(mboxPath)
	if err != nil {
		return
	}
	defer closeStore(st)
	for i := range slots {
		if slots[i].HoldEventID <= 0 {
			continue
		}
		if err := st.SoftDeleteObject(slots[i].HoldEventID); err != nil {
			logError("poll-hold-delete", err, logging.Fields{"event": slots[i].HoldEventID})
		}
	}
}

func (s *Server) createFinalMeetingEvent(mboxPath string, poll directory.MeetingPoll, slot directory.MeetingPollSlot) int64 {
	st, err := objectstore.OpenExisting(mboxPath)
	if err != nil {
		return 0
	}
	defer closeStore(st)
	var reqAtt, optAtt []string
	for i := range poll.Participants {
		if strings.EqualFold(poll.Participants[i].Email, poll.OrganizerEmail) {
			continue
		}
		if poll.Participants[i].Required {
			reqAtt = append(reqAtt, poll.Participants[i].Email)
		} else {
			optAtt = append(optAtt, poll.Participants[i].Email)
		}
	}
	busy := int(mapi.BusyBusy)
	ev := eventJSON{
		Summary:           poll.Title,
		Description:       poll.Description,
		Location:          poll.Location,
		Start:             time.Unix(slot.StartAt, 0).UTC().Format(time.RFC3339),
		End:               time.Unix(slot.EndAt, 0).UTC().Format(time.RFC3339),
		Timezone:          poll.Timezone,
		BusyStatus:        &busy,
		Attendees:         reqAtt,
		OptionalAttendees: optAtt,
		SendInvite:        true,
	}
	evID, err := storeEvent(st, ev, mapi.PrivateFIDCalendar, poll.OrganizerEmail)
	if err != nil {
		logError("poll-final-create", err, logging.Fields{"poll": poll.ID})
		return 0
	}
	if len(reqAtt)+len(optAtt) > 0 {
		s.sendInvitation(st, evID, poll.OrganizerEmail, "meeting-request", ev)
	}
	return evID
}

func (s *Server) sendMeetingPollInvites(organizer, mboxPath string, poll directory.MeetingPoll) {
	base := "https://" + s.hostname
	if s.hostname == "" {
		base = ""
	}
	for i := range poll.Participants {
		pt := poll.Participants[i]
		link := fmt.Sprintf("%s/poll/%s?p=%s", base, poll.Token, pt.VoterToken)
		body := fmt.Sprintf(
			"<p>You are invited to vote on a time for <strong>%s</strong>.</p><p><a href=\"%s\">Vote on meeting times</a></p>",
			html.EscapeString(poll.Title), html.EscapeString(link),
		)
		raw, err := s.buildOutgoing(organizer, organizer, sendRequest{
			To: []string{pt.Email}, Subject: headerSafe("Meeting poll: " + poll.Title),
			Body: body, IsHTML: true,
		})
		if err != nil {
			logError("poll-invite-build", err, logging.Fields{"poll": poll.ID, "to": pt.Email})
			continue
		}
		if _, _, sErr := mta.SendAndRelayWithDLP(s.accounts, s.spool, organizer, []string{pt.Email}, raw, time.Now().UTC(), mta.DLPSendOptions{}); sErr != nil {
			logError("poll-invite-send", sErr, logging.Fields{"poll": poll.ID, "to": pt.Email})
		}
	}
	if mboxPath == "" {
		return
	}
}
