package objectstore

import "testing"

// TestMeetingResponseFlagsKeepTheOperatorsSettings proves the user's flag write
// changes only the flags it names. The operator sets automatic acceptance from
// the admin panel in another process; a user's webmail save that wrote the whole
// configuration from an earlier read would turn it back off.
func TestMeetingResponseFlagsKeepTheOperatorsSettings(t *testing.T) {
	s := openTestStore(t)
	if err := s.SetMeetingConfig(MeetingConfig{AutoAccept: true, DeclineConflict: true, LeaveCancellationsUnprocessed: true}); err != nil {
		t.Fatal(err)
	}
	on := true
	if err := s.SetMeetingResponseFlags(&on, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetMeetingConfig()
	if err != nil {
		t.Fatal(err)
	}
	want := MeetingConfig{AutoAccept: true, DeclineConflict: true, RemoveRequestOnResponse: true, LeaveCancellationsUnprocessed: true}
	if got != want {
		t.Errorf("config = %+v, want %+v", got, want)
	}
}

// TestMeetingConfigRoundTrip proves the automatic meeting-processing settings persist
// through the store-root properties, read back as all-false on a fresh mailbox (no
// automatic processing by default), and update independently. The delivery engine
// gates booking on these, so a misread would silently book or ignore invitations.
func TestMeetingConfigRoundTrip(t *testing.T) {
	s := openTestStore(t)

	got, err := s.GetMeetingConfig()
	if err != nil {
		t.Fatalf("GetMeetingConfig on a fresh store: %v", err)
	}
	if got.AutoAccept || got.DeclineRecurring || got.DeclineConflict {
		t.Errorf("fresh store meeting config = %+v, want all false", got)
	}

	want := MeetingConfig{AutoAccept: true, DeclineRecurring: false, DeclineConflict: true}
	if err := s.SetMeetingConfig(want); err != nil {
		t.Fatalf("SetMeetingConfig: %v", err)
	}
	got, err = s.GetMeetingConfig()
	if err != nil {
		t.Fatalf("GetMeetingConfig after set: %v", err)
	}
	if got != want {
		t.Errorf("meeting config = %+v, want %+v", got, want)
	}
}

// TestCancellationProcessingDefaultsOn proves a fresh mailbox processes delivered
// meeting cancellations, that the setting round-trips, and that writing a
// configuration which never names it leaves processing on.
func TestCancellationProcessingDefaultsOn(t *testing.T) {
	s := openTestStore(t)
	got, err := s.GetMeetingConfig()
	if err != nil || got.LeaveCancellationsUnprocessed {
		t.Fatalf("fresh store: leave unprocessed = %v (err %v), want false", got.LeaveCancellationsUnprocessed, err)
	}
	for _, leave := range []bool{true, false} {
		if err := s.SetMeetingConfig(MeetingConfig{AutoAccept: true, LeaveCancellationsUnprocessed: leave}); err != nil {
			t.Fatalf("SetMeetingConfig: %v", err)
		}
		got, err = s.GetMeetingConfig()
		if err != nil || got.LeaveCancellationsUnprocessed != leave || !got.AutoAccept {
			t.Errorf("after set %v: config = %+v (err %v)", leave, got, err)
		}
	}
}

// TestMeetingConfigPartialSeriesAndBounds verifies persistence and bounds clamping
// for partial recurring series acceptance fields.
func TestMeetingConfigPartialSeriesAndBounds(t *testing.T) {
	s := openTestStore(t)
	want := MeetingConfig{
		AutoAccept:               true,
		DeclineConflict:          true,
		AllowPartialSeriesAccept: true,
		MaxConflictInstances:     3,
		MaxConflictPercent:       25,
		ConflictHorizonDays:      365,
	}
	if err := s.SetMeetingConfig(want); err != nil {
		t.Fatalf("SetMeetingConfig: %v", err)
	}
	got, err := s.GetMeetingConfig()
	if err != nil {
		t.Fatalf("GetMeetingConfig: %v", err)
	}
	if got != want {
		t.Errorf("config = %+v, want %+v", got, want)
	}
	clamped := MeetingConfig{
		MaxConflictInstances: -5,
		MaxConflictPercent:   150,
		ConflictHorizonDays:  999,
	}
	if err := s.SetMeetingConfig(clamped); err != nil {
		t.Fatalf("SetMeetingConfig clamped: %v", err)
	}
	got, err = s.GetMeetingConfig()
	if err != nil {
		t.Fatalf("GetMeetingConfig clamped: %v", err)
	}
	if got.MaxConflictInstances != 0 || got.MaxConflictPercent != 100 || got.ConflictHorizonDays != MaxConflictHorizonDays {
		t.Errorf("clamped = %+v, want inst=0 pct=100 horizon=%d", got, MaxConflictHorizonDays)
	}
}

// TestCalendarTimezoneDeadPropsRoundTrip checks RFC 4791 calendar-timezone and
// RFC 7809 calendar-timezone-id persistence on the calendar folder.
func TestCalendarTimezoneDeadPropsRoundTrip(t *testing.T) {
	s := openTestStore(t)
	const fid int64 = 10
	assertCalTZAbsent(t, s, fid)
	const sampleVTZ = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Istanbul\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n"
	if err := s.SetCalendarTimezone(fid, sampleVTZ); err != nil {
		t.Fatalf("SetCalendarTimezone: %v", err)
	}
	if err := s.SetCalendarTimezoneID(fid, "Europe/Istanbul"); err != nil {
		t.Fatalf("SetCalendarTimezoneID: %v", err)
	}
	assertCalTZValues(t, s, fid, sampleVTZ, "Europe/Istanbul")
	if err := s.RemoveCalendarTimezone(fid); err != nil {
		t.Fatalf("RemoveCalendarTimezone: %v", err)
	}
	if err := s.RemoveCalendarTimezoneID(fid); err != nil {
		t.Fatalf("RemoveCalendarTimezoneID: %v", err)
	}
	assertCalTZAbsent(t, s, fid)
}

func assertCalTZAbsent(t *testing.T, s *Store, fid int64) {
	t.Helper()
	if _, ok, err := s.GetCalendarTimezone(fid); err != nil || ok {
		t.Fatalf("calendar-timezone expected absent: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.GetCalendarTimezoneID(fid); err != nil || ok {
		t.Fatalf("calendar-timezone-id expected absent: ok=%v err=%v", ok, err)
	}
}

func assertCalTZValues(t *testing.T, s *Store, fid int64, wantTZ, wantID string) {
	t.Helper()
	if gotTZ, okTZ, err := s.GetCalendarTimezone(fid); err != nil || !okTZ || gotTZ != wantTZ {
		t.Fatalf("GetCalendarTimezone = %q, %v, %v", gotTZ, okTZ, err)
	}
	if gotID, okID, err := s.GetCalendarTimezoneID(fid); err != nil || !okID || gotID != wantID {
		t.Fatalf("GetCalendarTimezoneID = %q, %v, %v", gotID, okID, err)
	}
}
