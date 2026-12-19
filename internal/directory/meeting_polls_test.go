package directory

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMeetingPollSettingsAndLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	root := t.TempDir()
	if _, err := d.CreateDomain("poll.test", filepath.Join(root, "dom")); err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	const org = "alice@poll.test"
	seedUser(t, d, root, org, "StrongPass!123")

	assertPollSettingsRoundTrip(t, d)
	poll := createSamplePoll(t, d, org)
	assertVotesFinalizeAndIsolation(t, d, org, poll)
}

func assertPollSettingsRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := DefaultMeetingPollSettings()
	bad.MaxSlotsPerPoll = 1
	if err := ValidateMeetingPollSettings(bad); err == nil {
		t.Fatal("expected max_slots_per_poll=1 rejected")
	}
	want := MeetingPollSettings{
		Enabled: true, AllowExternalVoters: false, AllowOpenVoting: true,
		AllowCalendarHolds: true, AllowAutoSchedule: false,
		MaxActivePollsPerUser: 20, MaxSlotsPerPoll: 10, MaxParticipantsPerPoll: 25, DefaultExpiryDays: 7,
	}
	mustNoErr(t, "SetMeetingPollSettings", d.SetMeetingPollSettings(want))
	got, found, err := d.GetMeetingPollSettings()
	mustNoErr(t, "GetMeetingPollSettings", err)
	if !found || got.MaxSlotsPerPoll != 10 || got.AllowExternalVoters || got.AllowAutoSchedule {
		t.Fatalf("unexpected settings: found=%t got=%+v", found, got)
	}
}

func createSamplePoll(t *testing.T, d *SQLDirectory, org string) MeetingPoll {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Hour).Add(24 * time.Hour)
	p, err := d.CreateMeetingPoll(MeetingPoll{
		OrganizerEmail: org, Title: "Design Sync", Location: "Room A", DurationMinutes: 30, Timezone: "UTC",
		HoldSlots: true, AutoSchedule: true, AllowOpenVoting: false, ExpiresAt: base.Add(7 * 24 * time.Hour).Unix(),
		Slots: []MeetingPollSlot{
			{StartAt: base.Unix(), EndAt: base.Add(30 * time.Minute).Unix()},
			{StartAt: base.Add(time.Hour).Unix(), EndAt: base.Add(90 * time.Minute).Unix()},
		},
		Participants: []MeetingPollParticipant{
			{Email: "bob@poll.test", Name: "Bob", Required: true},
		},
	})
	mustNoErr(t, "CreateMeetingPoll", err)
	if len(p.Slots) != 2 || len(p.Participants) != 1 || p.Participants[0].VoterToken == "" {
		t.Fatalf("unexpected created poll: %+v", p)
	}
	cnt, err := d.CountOpenMeetingPollsForOrganizer(org)
	mustNoErr(t, "CountOpenMeetingPollsForOrganizer", err)
	wantEq(t, "open poll count", cnt, 1)
	return p
}

func assertVotesFinalizeAndIsolation(t *testing.T, d *SQLDirectory, org string, poll MeetingPoll) {
	t.Helper()
	partID := poll.Participants[0].ID
	slotID := poll.Slots[0].ID
	mustNoErr(t, "SaveMeetingPollVotes", d.SaveMeetingPollVotes(poll.ID, partID, map[int64]string{slotID: PollVoteYes}))
	if err := d.SaveMeetingPollVotes(poll.ID, partID, map[int64]string{slotID: "maybe"}); err == nil {
		t.Fatal("expected invalid vote rejected")
	}
	ok, err := d.FinalizeMeetingPoll(poll.ID, org, slotID, 0)
	mustNoErr(t, "FinalizeMeetingPoll", err)
	wantEq(t, "first finalize ok", ok, true)
	again, err := d.FinalizeMeetingPoll(poll.ID, org, slotID, 0)
	mustNoErr(t, "second FinalizeMeetingPoll", err)
	wantEq(t, "second finalize rejected", again, false)

	if _, found, err := d.GetMeetingPollForOrganizer(poll.ID, "other@poll.test"); err != nil || found {
		t.Fatalf("cross-organizer read leaked: found=%t err=%v", found, err)
	}
	if err := d.DeleteMeetingPoll(poll.ID, "other@poll.test"); !errors.Is(err, ErrMeetingPollNotFound) {
		t.Fatalf("cross-organizer delete err=%v, want ErrMeetingPollNotFound", err)
	}
	mustNoErr(t, "DeleteMeetingPoll", d.DeleteMeetingPoll(poll.ID, org))
}
