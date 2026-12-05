package imap

import (
	"testing"

	"hermex/internal/directory"
)

type auditIMAPAccounts struct {
	directory.StaticAccounts
	events []directory.AuditEvent
}

func (a *auditIMAPAccounts) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	a.events = append(a.events, ev)
	return int64(len(a.events)), nil
}

func TestACLAudit(t *testing.T) {
	accs := &auditIMAPAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {Password: "secret", MailboxPath: t.TempDir()},
			"bob@hermex.test":   {Password: "secret", MailboxPath: t.TempDir()},
		},
	}
	srv := &Server{Accounts: accs}
	c := &conn{srv: srv, user: "alice@hermex.test"}
	c.recordACLAudit("mailbox.acl_set", "INBOX", "bob@hermex.test", "lrs")
	c.recordACLAudit("mailbox.acl_delete", "INBOX", "bob@hermex.test", "")

	if len(accs.events) != 2 {
		t.Fatalf("expected 2 IMAP ACL audit events, got %d", len(accs.events))
	}
	if accs.events[0].Source != directory.AuditSourceIMAP || accs.events[0].Action != "mailbox.acl_set" {
		t.Fatalf("unexpected first IMAP audit event: %+v", accs.events[0])
	}
	if accs.events[1].Source != directory.AuditSourceIMAP || accs.events[1].Action != "mailbox.acl_delete" {
		t.Fatalf("unexpected second IMAP audit event: %+v", accs.events[1])
	}
}
