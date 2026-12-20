package roomkiosk

import (
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
)

func openTestRoomStore(t *testing.T) *objectstore.Store {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "room"))
	if err != nil {
		t.Fatalf("open room store: %v", err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close room store: %v", cErr)
		}
	})
	return st
}

func seedMeeting(t *testing.T, st *objectstore.Store, ics string, sensitivity int32) int64 {
	t.Helper()
	msg, err := oxcical.Import([]byte(ics), oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("import ics: %v", err)
	}
	if sensitivity > 0 {
		msg.Props.Set(mapi.PrSensitivity, sensitivity)
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), msg)
	if err != nil {
		t.Fatalf("create meeting: %v", err)
	}
	return id
}

func TestBuildDisplayStatePrivacyAndSmartDurations(t *testing.T) {
	st := openTestRoomStore(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:priv-1\r\n" +
		"DTSTART:20261220T102500Z\r\nDTEND:20261220T110000Z\r\n" +
		"SUMMARY:Executive Merger Review\r\nORGANIZER:mailto:ceo@hermex.test\r\n" +
		"CLASS:PRIVATE\r\nX-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	seedMeeting(t, st, ics, 2)

	cfg := directory.RoomKioskConfig{
		RoomEmail:           "boardroom@hermex.test",
		Slug:                "boardroom",
		KioskEnabled:        true,
		CheckinRequired:     true,
		HidePrivateSubjects: true,
	}
	policy := directory.DefaultRoomKioskSettings()
	ds, err := BuildDisplayState(st, cfg, policy, "Boardroom", 12, nil, now, "UTC")
	if err != nil {
		t.Fatalf("BuildDisplayState: %v", err)
	}
	if ds.Status != StatusFree {
		t.Fatalf("status = %q, want %q", ds.Status, StatusFree)
	}
	if ds.Next == nil || !ds.Next.IsPrivate {
		t.Fatalf("expected private next meeting, got %+v", ds.Next)
	}
	if ds.Next.Subject != "" || ds.Next.OrganizerEmail != "" {
		t.Fatalf("private meeting leaked metadata: %+v", ds.Next)
	}
	if len(ds.BookNowDurations) != 1 || ds.BookNowDurations[0] != 15 {
		t.Fatalf("bookNowDurations = %v, want [15] (capped by 25m window)", ds.BookNowDurations)
	}
}

func TestBuildDisplayStateCheckinWindow(t *testing.T) {
	st := openTestRoomStore(t)
	now := time.Date(2026, 12, 20, 10, 5, 0, 0, time.UTC)
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:meet-1\r\n" +
		"DTSTART:20261220T100000Z\r\nDTEND:20261220T110000Z\r\n" +
		"SUMMARY:Sprint Sync\r\nORGANIZER:mailto:alice@hermex.test\r\n" +
		"X-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	seedMeeting(t, st, ics, 0)

	cfg := directory.RoomKioskConfig{
		RoomEmail:           "boardroom@hermex.test",
		Slug:                "boardroom",
		KioskEnabled:        true,
		CheckinRequired:     true,
		CheckinOpenMinutes:  10,
		AutoReleaseMinutes:  15,
		HidePrivateSubjects: true,
	}
	policy := directory.DefaultRoomKioskSettings()
	ds, err := BuildDisplayState(st, cfg, policy, "Boardroom", 12, nil, now, "UTC")
	if err != nil {
		t.Fatalf("BuildDisplayState: %v", err)
	}
	if ds.Status != StatusCheckinOpen || !ds.CanCheckIn || ds.ReleaseDeadline == nil {
		t.Fatalf("unexpected checkin state: %+v", ds)
	}
	checkins := []directory.RoomMeetingCheckin{{
		RoomEmail:       cfg.RoomEmail,
		ICalUID:         "meet-1",
		OccurrenceStart: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC).Unix(),
		Status:          directory.RoomCheckinStatusCheckedIn,
	}}
	ds2, err := BuildDisplayState(st, cfg, policy, "Boardroom", 12, checkins, now, "UTC")
	if err != nil {
		t.Fatalf("BuildDisplayState after checkin: %v", err)
	}
	if ds2.Status != StatusBusy || ds2.CanCheckIn || !ds2.CanEndEarly {
		t.Fatalf("unexpected busy state: %+v", ds2)
	}
}

func TestComputeBookNowDurationsShortGap(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	next := &DisplayMeeting{Start: now.Add(11 * time.Minute)}
	got := ComputeBookNowDurations(next, 60, now)
	if len(got) != 1 || got[0] != 11 {
		t.Fatalf("short gap durations = %v, want [11]", got)
	}
	tooShort := &DisplayMeeting{Start: now.Add(3 * time.Minute)}
	if gotEmpty := ComputeBookNowDurations(tooShort, 60, now); len(gotEmpty) != 0 {
		t.Fatalf("too-short gap durations = %v, want empty", gotEmpty)
	}
}
