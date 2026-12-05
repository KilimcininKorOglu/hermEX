package dav

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
)

type auditDAVAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditDAVAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func TestSharedAudit(t *testing.T) {
	aliceDir := provisioned(t, "alice")
	bobDir := provisioned(t, "bob")
	carolDir := provisioned(t, "carol")
	grantWriteDelegate(t, aliceDir, "bob@hermex.test")

	accs := &auditDAVAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:            {Password: testPass, MailboxPath: aliceDir},
			"bob@hermex.test":   {Password: testPass, MailboxPath: bobDir},
			"carol@hermex.test": {Password: testPass, MailboxPath: carolDir},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "hermex.test").Handler())
	t.Cleanup(ts.Close)

	aliceCal := "/dav/calendars/" + testUser + "/calendar/shared.ics"
	ev := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:s-audit\r\nSUMMARY:Shared\r\n" +
		"DTSTART:20260701T140000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"

	if code := authReq(t, ts, "PUT", aliceCal, "bob@hermex.test", ev); code != http.StatusCreated {
		t.Fatalf("delegate PUT status = %d, want 201", code)
	}
	if code := authReq(t, ts, "GET", aliceCal, "carol@hermex.test", ""); code != http.StatusForbidden {
		t.Fatalf("non-delegate GET status = %d, want 403", code)
	}

	assertDAVAudit(t, accs.events, "bob@hermex.test", "mailbox.delegate_write", directory.AuditOutcomeSuccess)
	assertDAVAudit(t, accs.events, "carol@hermex.test", "mailbox.delegate_read", directory.AuditOutcomeDenied)
}

func assertDAVAudit(t *testing.T, events []directory.AuditEvent, actor, action, outcome string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceDAV && ev.Actor == actor && ev.Action == action && ev.Outcome == outcome && ev.Target == testUser {
			return
		}
	}
	t.Fatalf("missing DAV audit (%s, %s, %s) in %+v", actor, action, outcome, events)
}
