package directory

import (
	"strings"
	"testing"
)

func TestMailboxAuditSettingsAndFiltering(t *testing.T) {
	// Source: approved mailbox audit policy requiring delegate/admin enabled and owner disabled by default.
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	mustNoErr(t, "reset settings", d.SetMailboxAuditSettings(DefaultMailboxAuditSettings()))
	t.Cleanup(func() {
		cleanTables(t, db)
		mustNoErr(t, "restore settings", d.SetMailboxAuditSettings(DefaultMailboxAuditSettings()))
	})

	domID, err := d.CreateDomain("mbaudit.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	if domID <= 0 {
		t.Fatal("domain id must be positive")
	}
	assertMailboxAuditDefaults(t, d)
	assertMailboxAuditSanitizeAndRecord(t, d)
}

func assertMailboxAuditDefaults(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cfg, _, err := d.GetMailboxAuditSettings()
	mustNoErr(t, "GetMailboxAuditSettings", err)
	if !cfg.Enabled || !cfg.DelegateRead || !cfg.AdminAccess || cfg.OwnerAccess {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if !cfg.ShouldRecord(AuditActorDelegate, MailboxAuditActionRead) || cfg.ShouldRecord(AuditActorOwner, MailboxAuditActionRead) {
		t.Fatalf("default ShouldRecord mismatch: %+v", cfg)
	}
}

func assertMailboxAuditSanitizeAndRecord(t *testing.T, d *SQLDirectory) {
	t.Helper()
	recOwner, err := RecordMailboxAudit(d, AuditEvent{
		Source: AuditSourceWebmail, Action: MailboxAuditActionRead,
		Actor: "alice@mbaudit.test", ActorType: AuditActorOwner, Target: "alice@mbaudit.test",
	}, map[string]any{"subject": "Self"}, "alice@mbaudit.test")
	mustNoErr(t, "owner read", err)
	if recOwner {
		t.Fatal("owner read must be skipped while owner_access is false")
	}
	longSubj := strings.Repeat("S", 300)
	recDel, err := RecordMailboxAudit(d, AuditEvent{
		Source: AuditSourceWebmail, Action: MailboxAuditActionRead,
		Actor: "bob@mbaudit.test", ActorType: AuditActorDelegate, Target: "shared@mbaudit.test",
	}, map[string]any{"subject": longSubj, "body": "SECRET_BODY", "message_id": "inbox:7", "folder": "inbox"}, "shared@mbaudit.test")
	mustNoErr(t, "delegate read", err)
	if !recDel {
		t.Fatal("delegate read should be recorded")
	}
	entries, total, err := d.ListMailboxAuditEntries(AuditFilter{AllScopes: true, Target: "shared@mbaudit.test"})
	mustNoErr(t, "ListMailboxAuditEntries", err)
	if total != 1 || len(entries) != 1 {
		t.Fatalf("entries len=%d total=%d, want 1", len(entries), total)
	}
	if strings.Contains(entries[0].DetailsJSON, "SECRET_BODY") || len(entries[0].Subject) != 256 || entries[0].MessageID != "inbox:7" {
		t.Fatalf("unexpected sanitized entry: %+v", entries[0])
	}
}
