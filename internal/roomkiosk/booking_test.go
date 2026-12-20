package roomkiosk_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/ews"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcical"
	"hermex/internal/roomkiosk"
)

func openParityRoomStore(t *testing.T) *objectstore.Store {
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

func seedParityMeeting(t *testing.T, st *objectstore.Store, ics string) int64 {
	t.Helper()
	msg, err := oxcical.Import([]byte(ics), oxcical.Options{Resolver: st.GetNamedPropIDs})
	if err != nil {
		t.Fatalf("import ics: %v", err)
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDCalendar), msg)
	if err != nil {
		t.Fatalf("create meeting: %v", err)
	}
	return id
}

func TestBookNowConflictAndEndEarly(t *testing.T) {
	st := openParityRoomStore(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	res, err := roomkiosk.BookNow(st, "boardroom@hermex.test", roomkiosk.BookNowRequest{
		DurationMinutes: 30,
		Subject:         "Quick Call",
		OrganizerName:   "Alice",
		OrganizerEmail:  "alice@hermex.test",
	}, 60, now)
	if err != nil {
		t.Fatalf("BookNow: %v", err)
	}
	if res.EventID <= 0 || res.ICalUID == "" {
		t.Fatalf("unexpected BookNow result: %+v", res)
	}
	_, err = roomkiosk.BookNow(st, "boardroom@hermex.test", roomkiosk.BookNowRequest{DurationMinutes: 15}, 60, now.Add(5*time.Minute))
	if !errors.Is(err, roomkiosk.ErrSlotConflict) {
		t.Fatalf("overlap error = %v, want ErrSlotConflict", err)
	}
	assertFreeBusyCount(t, st, now.Add(-1*time.Hour), now.Add(2*time.Hour), 1)

	rel, err := roomkiosk.EndEarly(st, res.ICalUID, res.Start, now.Add(10*time.Minute))
	if err != nil || !rel.Released {
		t.Fatalf("EndEarly = (%+v, %v), want released", rel, err)
	}
	assertFreeBusyCount(t, st, now.Add(11*time.Minute), now.Add(2*time.Hour), 0)
}

func assertFreeBusyCount(t *testing.T, st *objectstore.Store, start, end time.Time, want int) {
	t.Helper()
	fb, err := ews.CalendarFreeBusy(st, start, end, false)
	if err != nil {
		t.Fatalf("CalendarFreeBusy: %v", err)
	}
	if len(fb) != want {
		t.Fatalf("EWS freebusy count = %d, want %d", len(fb), want)
	}
}
