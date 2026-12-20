package roomkiosk

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeKioskStore struct {
	policy    directory.RoomKioskSettings
	configs   []directory.RoomKioskConfig
	checkins  map[string]directory.RoomMeetingCheckin
	requests  []directory.RoomServiceRequest
	cancelled []directory.RoomServiceRequest
}

func (f *fakeKioskStore) GetRoomKioskSettings() (directory.RoomKioskSettings, bool, error) {
	return f.policy, true, nil
}

func (f *fakeKioskStore) ListRoomKioskConfigs() ([]directory.RoomKioskConfig, error) {
	return f.configs, nil
}

func (f *fakeKioskStore) GetRoomMeetingCheckin(room, uid string, start int64) (directory.RoomMeetingCheckin, bool, error) {
	k := occKey(uid, time.Unix(start, 0)) + "|" + room
	rec, ok := f.checkins[k]
	return rec, ok, nil
}

func (f *fakeKioskStore) TryClaimRoomAutoRelease(rec directory.RoomMeetingCheckin) (bool, error) {
	k := occKey(rec.ICalUID, time.Unix(rec.OccurrenceStart, 0)) + "|" + rec.RoomEmail
	if _, exists := f.checkins[k]; exists {
		return false, nil
	}
	rec.Status = directory.RoomCheckinStatusReleased
	f.checkins[k] = rec
	return true, nil
}

func (f *fakeKioskStore) AutoCancelRoomServiceRequestsForOccurrence(room, uid string, start int64) ([]directory.RoomServiceRequest, error) {
	var out []directory.RoomServiceRequest
	for i := range f.requests {
		r := f.requests[i]
		if r.RoomEmail == room && r.ICalUID == uid && r.OccurrenceStart == start && r.Status == directory.RoomServiceStatusRequested {
			f.requests[i].Status = directory.RoomServiceStatusAutoCancelled
			out = append(out, f.requests[i])
			f.cancelled = append(f.cancelled, f.requests[i])
		}
	}
	return out, nil
}

type fakeResolver struct {
	maildir string
	nodeID  int
}

func (r fakeResolver) ResolveRoute(_ string) (string, int, bool) {
	return r.maildir, r.nodeID, true
}

func TestSweepLocalRoomsIdempotentAndCancelsServices(t *testing.T) {
	roomDir := filepath.Join(t.TempDir(), "room")
	st, err := objectstore.Open(roomDir)
	if err != nil {
		t.Fatalf("open room store: %v", err)
	}
	start := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:noshow-1\r\n" +
		"DTSTART:20261220T100000Z\r\nDTEND:20261220T110000Z\r\n" +
		"SUMMARY:No Show\r\nORGANIZER:mailto:alice@hermex.test\r\n" +
		"X-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	seedMeeting(t, st, ics, 0)
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close: %v", cErr)
	}

	fk := &fakeKioskStore{
		policy: directory.DefaultRoomKioskSettings(),
		configs: []directory.RoomKioskConfig{{
			RoomEmail:          "boardroom@hermex.test",
			Slug:               "boardroom",
			KioskEnabled:       true,
			CheckinRequired:    true,
			AutoReleaseMinutes: 15,
		}},
		checkins: make(map[string]directory.RoomMeetingCheckin),
		requests: []directory.RoomServiceRequest{{
			ID:              1,
			RoomEmail:       "boardroom@hermex.test",
			ICalUID:         "noshow-1",
			OccurrenceStart: start.Unix(),
			RequestType:     directory.RoomServiceTypeCatering,
			ItemName:        "Coffee",
			Quantity:        1,
			Status:          directory.RoomServiceStatusRequested,
		}},
	}
	n1, err := SweepLocalRooms(context.Background(), fk, fakeResolver{maildir: roomDir, nodeID: 1}, nil, 1, start.Add(20*time.Minute), nil)
	if err != nil || n1 != 1 {
		t.Fatalf("first sweep = (%d, %v), want (1, nil)", n1, err)
	}
	if len(fk.cancelled) != 1 || fk.cancelled[0].Status != directory.RoomServiceStatusAutoCancelled {
		t.Fatalf("expected bound catering request auto_cancelled, got %+v", fk.cancelled)
	}
	// Second sweep must be a no-op (idempotent).
	n2, err := SweepLocalRooms(context.Background(), fk, fakeResolver{maildir: roomDir, nodeID: 1}, nil, 1, start.Add(21*time.Minute), nil)
	if err != nil || n2 != 0 {
		t.Fatalf("second sweep = (%d, %v), want (0, nil)", n2, err)
	}
}
