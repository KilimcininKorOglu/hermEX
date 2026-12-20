package roomkiosk_test

import (
	"strings"
	"testing"
	"time"

	"hermex/internal/roomkiosk"
)

func TestReleaseOccurrenceRecurringSeriesAndITIPReply(t *testing.T) {
	roomSt := openParityRoomStore(t)
	day1 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	ics := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:series-rel-1\r\n" +
		"DTSTART:20261220T100000Z\r\nDTEND:20261220T103000Z\r\n" +
		"RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Daily Standup\r\n" +
		"ORGANIZER:mailto:alice@hermex.test\r\n" +
		"X-MICROSOFT-CDO-BUSYSTATUS:BUSY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	seedParityMeeting(t, roomSt, ics)

	var sentFrom string
	var sentTo []string
	var sentRaw []byte
	sender := func(from string, recipients []string, raw []byte, _ time.Time) error {
		sentFrom = from
		sentTo = recipients
		sentRaw = raw
		return nil
	}
	res, err := roomkiosk.ReleaseOccurrence(
		roomSt, sender,
		"boardroom@hermex.test", "series-rel-1", day1,
		"alice@hermex.test", "Daily Standup", true, day1.Add(16*time.Minute),
	)
	if err != nil {
		t.Fatalf("ReleaseOccurrence: %v", err)
	}
	if !res.Released || !res.Series || !res.Notified {
		t.Fatalf("ReleaseOccurrence = %+v, want released=true series=true notified=true", res)
	}

	assertDeclinedReply(t, sentFrom, sentTo, sentRaw)
	assertFreeBusyCount(t, roomSt, day1, day1.Add(1*time.Hour), 0)
	assertFreeBusyCount(t, roomSt, day2, day2.Add(1*time.Hour), 1)
}

func assertDeclinedReply(t *testing.T, from string, to []string, raw []byte) {
	t.Helper()
	if from != "boardroom@hermex.test" || len(to) != 1 || to[0] != "alice@hermex.test" {
		t.Fatalf("unexpected mail routing from=%q to=%v", from, to)
	}
	if !strings.Contains(string(raw), "PARTSTAT=DECLINED") || !strings.Contains(string(raw), "RECURRENCE-ID") {
		t.Fatalf("expected declined recurring iTIP reply, got:\n%s", string(raw))
	}
}
