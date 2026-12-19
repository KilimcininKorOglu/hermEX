package webmailapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeMeetingPollStore struct {
	directory.StaticAccounts
	settings directory.MeetingPollSettings
	foundSet bool
	polls    map[string]directory.MeetingPoll
	nextID   int64
}

func (f *fakeMeetingPollStore) Authenticate(user, password string) (string, bool) {
	if password == "" {
		return "", false
	}
	return f.Resolve(user)
}
func (f *fakeMeetingPollStore) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}
func (f *fakeMeetingPollStore) IsLocalDomain(dom string) (bool, error) {
	return dom == "acme.test", nil
}
func (f *fakeMeetingPollStore) GetMeetingPollSettings() (directory.MeetingPollSettings, bool, error) {
	if !f.foundSet {
		return directory.DefaultMeetingPollSettings(), false, nil
	}
	return f.settings, true, nil
}
func (f *fakeMeetingPollStore) CountOpenMeetingPollsForOrganizer(org string) (int, error) {
	n := 0
	for _, p := range f.polls {
		if p.OrganizerEmail == org && p.Status == directory.MeetingPollOpen {
			n++
		}
	}
	return n, nil
}
func (f *fakeMeetingPollStore) CreateMeetingPoll(p directory.MeetingPoll) (directory.MeetingPoll, error) {
	if f.polls == nil {
		f.polls = map[string]directory.MeetingPoll{}
	}
	p.ID = "mp-test-1"
	p.Token = "poll-tok-1"
	p.Status = directory.MeetingPollOpen
	for i := range p.Slots {
		f.nextID++
		p.Slots[i].ID = f.nextID
		p.Slots[i].PollID = p.ID
	}
	for i := range p.Participants {
		f.nextID++
		p.Participants[i].ID = f.nextID
		p.Participants[i].PollID = p.ID
		p.Participants[i].VoterToken = "vt-" + strconv.FormatInt(f.nextID, 10)
	}
	f.polls[p.ID] = p
	return p, nil
}
func (f *fakeMeetingPollStore) SetMeetingPollSlotHoldID(slotID, holdEventID int64) error {
	for pid, p := range f.polls {
		for i := range p.Slots {
			if p.Slots[i].ID == slotID {
				p.Slots[i].HoldEventID = holdEventID
				f.polls[pid] = p
				return nil
			}
		}
	}
	return nil
}
func (f *fakeMeetingPollStore) AddMeetingPollSlot(pollID, org string, startAt, endAt int64) (directory.MeetingPollSlot, error) {
	p, ok := f.polls[pollID]
	if !ok || p.OrganizerEmail != org {
		return directory.MeetingPollSlot{}, directory.ErrMeetingPollNotFound
	}
	f.nextID++
	s := directory.MeetingPollSlot{ID: f.nextID, PollID: pollID, StartAt: startAt, EndAt: endAt}
	p.Slots = append(p.Slots, s)
	f.polls[pollID] = p
	return s, nil
}
func (f *fakeMeetingPollStore) GetMeetingPollForOrganizer(id, org string) (directory.MeetingPoll, bool, error) {
	p, ok := f.polls[id]
	if !ok || p.OrganizerEmail != org {
		return directory.MeetingPoll{}, false, nil
	}
	return p, true, nil
}
func (f *fakeMeetingPollStore) GetMeetingPollByToken(tok string) (directory.MeetingPoll, bool, error) {
	for _, p := range f.polls {
		if p.Token == tok {
			return p, true, nil
		}
	}
	return directory.MeetingPoll{}, false, nil
}
func (f *fakeMeetingPollStore) ListMeetingPollsForOrganizer(org string, limit int) ([]directory.MeetingPoll, error) {
	var out []directory.MeetingPoll
	for _, p := range f.polls {
		if p.OrganizerEmail == org && (limit <= 0 || len(out) < limit) {
			out = append(out, p)
		}
	}
	return out, nil
}
func (f *fakeMeetingPollStore) UpsertOpenPollParticipant(pollID, email, name string) (directory.MeetingPollParticipant, error) {
	p := f.polls[pollID]
	f.nextID++
	pt := directory.MeetingPollParticipant{ID: f.nextID, PollID: pollID, Email: email, Name: name, VoterToken: "vt-open"}
	p.Participants = append(p.Participants, pt)
	f.polls[pollID] = p
	return pt, nil
}
func (f *fakeMeetingPollStore) SaveMeetingPollVotes(pollID string, participantID int64, votes map[int64]string) error {
	p := f.polls[pollID]
	for sid, v := range votes {
		p.Votes = append(p.Votes, directory.MeetingPollVote{PollID: pollID, SlotID: sid, ParticipantID: participantID, Vote: v})
	}
	f.polls[pollID] = p
	return nil
}
func (f *fakeMeetingPollStore) FinalizeMeetingPoll(pollID, org string, slotID, finalEventID int64) (bool, error) {
	p, ok := f.polls[pollID]
	if !ok || p.OrganizerEmail != org || p.Status != directory.MeetingPollOpen {
		return false, nil
	}
	p.Status, p.WinningSlotID, p.FinalEventID = directory.MeetingPollFinalized, slotID, finalEventID
	f.polls[pollID] = p
	return true, nil
}
func (f *fakeMeetingPollStore) SetMeetingPollFinalEventID(pollID string, finalEventID int64) error {
	p := f.polls[pollID]
	p.FinalEventID = finalEventID
	f.polls[pollID] = p
	return nil
}
func (f *fakeMeetingPollStore) CancelMeetingPoll(pollID, org string) (bool, error) {
	p, ok := f.polls[pollID]
	if !ok || p.OrganizerEmail != org || p.Status != directory.MeetingPollOpen {
		return false, nil
	}
	p.Status = directory.MeetingPollCanceled
	f.polls[pollID] = p
	return true, nil
}
func (f *fakeMeetingPollStore) DeleteMeetingPoll(pollID, org string) error {
	p, ok := f.polls[pollID]
	if !ok || p.OrganizerEmail != org {
		return directory.ErrMeetingPollNotFound
	}
	delete(f.polls, pollID)
	return nil
}

func TestMeetingPollHoldVoteAndAutoScheduleITIP(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	for _, dir := range []string{aliceDir, bobDir} {
		st, err := objectstore.Open(dir)
		mustNoErr(t, "open store", err)
		mustNoErr(t, "close store", st.Close())
	}
	store := &fakeMeetingPollStore{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceDir},
			"bob@acme.test":   {MailboxPath: bobDir},
		},
		settings: directory.DefaultMeetingPollSettings(),
		foundSet: true,
	}
	secret := []byte("meeting-poll-test-secret-32bytes")
	srv := NewServer(store, store, nil, "mail.acme.test", secret, "", false)

	created := createPollWithHolds(t, srv, secret, aliceDir)
	assertHoldsAndSecurity(t, srv, secret, bobDir, created)
	assertVoteTriggersAutoFinalizeAndITIP(t, srv, aliceDir, bobDir, created)
}

func createPollWithHolds(t *testing.T, srv *Server, secret []byte, aliceDir string) directory.MeetingPoll {
	t.Helper()
	s1 := time.Now().UTC().Truncate(time.Hour).Add(48 * time.Hour)
	body, err := json.Marshal(createMeetingPollReq{
		Title: "Q1 Roadmap", Location: "Boardroom", DurationMinutes: 30, Timezone: "UTC",
		HoldSlots: true, AutoSchedule: true, AllowOpenVoting: false, SendEmails: false,
		Slots: []pollSlotInput{
			{Start: s1.Format(time.RFC3339), End: s1.Add(30 * time.Minute).Format(time.RFC3339)},
			{Start: s1.Add(time.Hour).Format(time.RFC3339), End: s1.Add(90 * time.Minute).Format(time.RFC3339)},
		},
		Participants: []pollParticipantInput{{Email: "bob@acme.test", Name: "Bob", Required: true}},
	})
	mustNoErr(t, "marshal create", err)
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/meeting-polls", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create poll status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out directory.MeetingPoll
	mustNoErr(t, "decode poll", json.Unmarshal(rec.Body.Bytes(), &out))
	if out.Slots[0].HoldEventID <= 0 || out.Slots[1].HoldEventID <= 0 {
		t.Fatalf("expected tentative hold events stored, got %+v", out.Slots)
	}
	return out
}

func assertHoldsAndSecurity(t *testing.T, srv *Server, secret []byte, bobDir string, poll directory.MeetingPoll) {
	t.Helper()
	// Cross-organizer read must fail with 404.
	cross := mergeCookieReq(t, srv, secret, "bob@acme.test", bobDir, http.MethodGet, "/api/v1/meeting-polls/"+poll.ID, nil)
	if cross.Code != http.StatusNotFound {
		t.Fatalf("cross-organizer GET status=%d, want 404", cross.Code)
	}
	// Anonymous open vote when AllowOpenVoting=false must fail with 403.
	rec := mergeCookieReq(t, srv, secret, "anon@acme.test", bobDir, http.MethodGet, "/api/v1/public/polls/"+poll.Token, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated private poll GET status=%d, want 403", rec.Code)
	}
}

func assertVoteTriggersAutoFinalizeAndITIP(t *testing.T, srv *Server, aliceDir, bobDir string, poll directory.MeetingPoll) {
	t.Helper()
	slotKey := strconv.FormatInt(poll.Slots[0].ID, 10)
	voteBody, err := json.Marshal(voteMeetingPollReq{
		VoterToken: poll.Participants[0].VoterToken,
		Votes:      map[string]string{slotKey: directory.PollVoteYes},
	})
	mustNoErr(t, "marshal vote", err)
	rec := mergeCookieReq(t, srv, []byte("unused"), "bob@acme.test", bobDir, http.MethodPost, "/api/v1/public/polls/"+poll.Token+"/vote", voteBody)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"autoScheduled":true`) {
		t.Fatalf("expected autoScheduled=true, status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Holds must be removed, leaving only the 1 finalized calendar event.
	stA, err := objectstore.OpenExisting(aliceDir)
	mustNoErr(t, "open alice", err)
	defer closeStore(stA)
	calObjs, err := stA.ListFolderObjects(int64(mapi.PrivateFIDCalendar))
	mustNoErr(t, "list alice calendar", err)
	if len(calObjs) != 1 {
		t.Fatalf("alice calendar objects=%d, want 1 finalized event (holds removed)", len(calObjs))
	}
	// Bob's inbox must receive a real iTIP METHOD:REQUEST email.
	stB, err := objectstore.OpenExisting(bobDir)
	mustNoErr(t, "open bob", err)
	defer closeStore(stB)
	msgs, err := stB.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list bob inbox", err)
	if len(msgs) != 1 {
		t.Fatalf("bob inbox count=%d, want 1 iTIP invite", len(msgs))
	}
	raw, err := stB.GetMessageRaw(int64(mapi.PrivateFIDInbox), msgs[0].UID)
	mustNoErr(t, "read bob invite", err)
	if !strings.Contains(strings.ToUpper(string(raw)), "METHOD:REQUEST") {
		t.Fatalf("expected METHOD:REQUEST iTIP payload, got:\n%s", raw)
	}
}
