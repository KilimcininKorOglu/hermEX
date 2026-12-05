package mta

import (
	"path/filepath"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

type auditMTAAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditMTAAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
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
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	st, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSendAs([]string{"alice@hermex.test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	accs := &auditMTAAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: aliceDir},
			"bob@hermex.test":   {MailboxPath: bobDir},
			"carol@hermex.test": {MailboxPath: carolDir},
		},
	}

	s := &session{accounts: accs, authUser: "alice@hermex.test", remoteAddr: "198.51.100.31:2525"}
	if err := s.Mail("bob@hermex.test", smtp.MailParams{}); err != nil {
		t.Fatalf("allowed SendAs MAIL FROM failed: %v", err)
	}
	if err := s.Mail("carol@hermex.test", smtp.MailParams{}); err == nil {
		t.Fatal("expected denied SendAs MAIL FROM error")
	}

	assertMTAAudit(t, accs.events, "mailbox.send_as", directory.AuditOutcomeSuccess, "bob@hermex.test")
	assertMTAAudit(t, accs.events, "mailbox.send_as", directory.AuditOutcomeDenied, "carol@hermex.test")
}

func assertMTAAudit(t *testing.T, events []directory.AuditEvent, action, outcome, target string) {
	t.Helper()
	for idx := range events {
		ev := events[idx]
		if ev.Source == directory.AuditSourceMTA && ev.Action == action && ev.Outcome == outcome && ev.Target == target && ev.RemoteIP == "198.51.100.31" {
			return
		}
	}
	t.Fatalf("missing MTA audit (%s, %s, %s) in %+v", action, outcome, target, events)
}
