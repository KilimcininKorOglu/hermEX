package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcfg"
)

func TestStoreWorkHoursDefaults(t *testing.T) {
	st := openSeededStore(t)
	initial, found, err := st.GetWorkHours()
	if err != nil {
		t.Fatalf("GetWorkHours initial: %v", err)
	}
	if found {
		t.Fatal("expected unset work hours initially")
	}
	if initial.StartMinute != 540 || initial.EndMinute != 1080 {
		t.Fatalf("unexpected defaults: %+v", initial)
	}
}

func TestStoreWorkHoursCreateAndInPlaceUpdate(t *testing.T) {
	st := openSeededStore(t)
	loc, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Fatalf("load zone: %v", err)
	}
	want := oxcfg.WorkHours{
		StartMinute: 8 * 60,
		EndMinute:   16 * 60,
		WorkDays:    []time.Weekday{time.Sunday, time.Monday, time.Tuesday, time.Wednesday, time.Thursday},
		TimeZone:    oxcfg.BuildWorkHoursTimeZone(loc, "Turkey Standard Time", 2026),
	}
	if err := st.SetWorkHours(want); err != nil {
		t.Fatalf("SetWorkHours create: %v", err)
	}
	got, found, err := st.GetWorkHours()
	if err != nil || !found {
		t.Fatalf("GetWorkHours saved: found=%v err=%v", found, err)
	}
	if got.StartMinute != 480 || got.EndMinute != 960 || got.TimeZone.BiasMinutes != -180 {
		t.Fatalf("unexpected stored work hours: %+v", got)
	}

	want.EndMinute = 17 * 60
	assertWorkHoursInPlaceUpdate(t, st, want)
}

func assertWorkHoursInPlaceUpdate(t *testing.T, st *Store, want oxcfg.WorkHours) {
	t.Helper()
	firstID := mustFindWorkHoursFAI(t, st)
	if err := st.SetWorkHours(want); err != nil {
		t.Fatalf("SetWorkHours update: %v", err)
	}
	secondID := mustFindWorkHoursFAI(t, st)
	if secondID != firstID {
		t.Fatalf("expected in-place update of FAI id %d, got %d", firstID, secondID)
	}
	got, found, err := st.GetWorkHours()
	if err != nil {
		t.Fatalf("GetWorkHours after update: %v", err)
	}
	if !found || got.EndMinute != 17*60 {
		t.Fatalf("re-read failed: got=%+v found=%v", got, found)
	}
}

func mustFindWorkHoursFAI(t *testing.T, st *Store) int64 {
	t.Helper()
	id, found, err := st.FindAssociatedByClass(int64(mapi.PrivateFIDCalendar), oxcfg.WorkHoursClass)
	if err != nil {
		t.Fatalf("FindAssociatedByClass: %v", err)
	}
	if !found || id == 0 {
		t.Fatalf("expected existing FAI id, got id=%d found=%v", id, found)
	}
	return id
}
