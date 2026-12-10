package oxcical

import (
	"strings"
	"testing"
)

func TestInjectAndExtractManagedAttachments(t *testing.T) {
	base := strings.Join([]string{
		"BEGIN:VCALENDAR",
		"VERSION:2.0",
		"PRODID:-//Test//EN",
		"BEGIN:VEVENT",
		"UID:ev-managed-1",
		"DTSTAMP:20260101T000000Z",
		"SUMMARY:Design Review",
		"DTSTART:20260105T090000Z",
		"DTEND:20260105T100000Z",
		"RRULE:FREQ=WEEKLY;COUNT=3",
		"END:VEVENT",
		"END:VCALENDAR",
	}, "\r\n") + "\r\n"

	list := []ManagedAttachLine{
		{
			ManagedID: "att-1",
			Filename:  "agenda.pdf",
			MimeType:  "application/pdf",
			Size:      1234,
			URL:       "https://mail.example.com/dav/attachments/alice@example.com/att-1",
		},
		{
			ManagedID:    "att-2",
			Filename:     "notes.txt",
			MimeType:     "text/plain",
			Size:         56,
			RecurrenceID: "20260112T090000Z",
			URL:          "https://mail.example.com/dav/attachments/alice@example.com/att-2",
		},
	}

	out, err := InjectManagedAttachments([]byte(base), list)
	if err != nil {
		t.Fatalf("InjectManagedAttachments: %v", err)
	}
	ids := ExtractManagedAttachIDs(out)
	if len(ids) != 2 || ids[0] != "att-1" || ids[1] != "att-2" {
		t.Fatalf("unexpected extracted managed IDs: %v\n%s", ids, string(out))
	}
	// Idempotency check when re-injected.
	out2, err := InjectManagedAttachments(out, list)
	if err != nil {
		t.Fatalf("re-inject: %v", err)
	}
	if ids2 := ExtractManagedAttachIDs(out2); len(ids2) != 2 {
		t.Fatalf("expected 2 IDs after idempotent re-inject, got %v", ids2)
	}
	if !strings.Contains(string(out), "RECURRENCE-ID:20260112T090000Z") {
		t.Fatalf("expected synthesized override VEVENT for RECURRENCE-ID:\n%s", string(out))
	}
}
