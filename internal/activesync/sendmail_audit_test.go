package activesync

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

type auditEASAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditEASAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func TestSendAsAudit(t *testing.T) {
	aliceDir := filepath.Join(t.TempDir(), "alice")
	bobDir := filepath.Join(t.TempDir(), "bob")
	carolDir := filepath.Join(t.TempDir(), "carol")
	dirs := []string{aliceDir, bobDir, carolDir}
	for idx := range dirs {
		st, err := objectstore.Open(dirs[idx])
		if err != nil {
			t.Fatal(err)
		}
		closeStore(t, st)
	}
	st, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSendAs([]string{testUser}); err != nil {
		t.Fatal(err)
	}
	closeStore(t, st)

	accs := &auditEASAccounts{
		StaticAccounts: directory.StaticAccounts{
			testUser:            {Password: testPass, MailboxPath: aliceDir},
			bobUser:             {Password: "bobpass", MailboxPath: bobDir},
			"carol@hermex.test": {Password: "carolpass", MailboxPath: carolDir},
		},
	}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	asBob := "From: bob@hermex.test\r\nTo: bob@hermex.test\r\nSubject: ok\r\nDate: Mon, 15 Jun 2026 09:00:00 +0000\r\nMessage-ID: <a1@hermex.test>\r\n\r\nhi\r\n"
	smOK := wbxml.Elem(wbxml.CMSendMail, wbxml.Opaque(wbxml.CMMIME, []byte(asBob)))
	if resp, out := postRaw(t, ts, "SendMail", wbxml.Marshal(smOK)); resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed SendAs status = %d: %s", resp.StatusCode, out)
	}

	asCarol := "From: carol@hermex.test\r\nTo: bob@hermex.test\r\nSubject: bad\r\nDate: Mon, 15 Jun 2026 09:00:00 +0000\r\nMessage-ID: <a2@hermex.test>\r\n\r\nhi\r\n"
	smDenied := wbxml.Elem(wbxml.CMSendMail, wbxml.Opaque(wbxml.CMMIME, []byte(asCarol)))
	if resp, out := postRaw(t, ts, "SendMail", wbxml.Marshal(smDenied)); resp.StatusCode != http.StatusOK {
		t.Fatalf("denied SendMail HTTP status = %d: %s", resp.StatusCode, out)
	}

	assertEASAudit(t, accs.events, "mailbox.send_as", directory.AuditOutcomeSuccess, bobUser)
	assertEASAudit(t, accs.events, "mailbox.send_as", directory.AuditOutcomeDenied, "carol@hermex.test")
}

func assertEASAudit(t *testing.T, events []directory.AuditEvent, action, outcome, target string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceActiveSync && ev.Action == action && ev.Outcome == outcome && ev.Target == target {
			return
		}
	}
	t.Fatalf("missing ActiveSync audit (%s, %s, %s) in %+v", action, outcome, target, events)
}
