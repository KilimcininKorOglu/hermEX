package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestMailboxAuditCLIFlags(t *testing.T) {
	// Source: CLI parity spec for search-mailbox-audit and set-mailbox-audit-settings flags.
	assertMailboxAuditCLIValid(t)
	assertMailboxAuditCLIRejects(t)
}

func assertMailboxAuditCLIValid(t *testing.T) {
	t.Helper()
	var f directory.AuditFilter
	for _, arg := range []string{"--mailbox=shared@example.com", "--actor=bob@example.com", "--actor-type=delegate", "--action=mailbox.read", "--limit=25", "--offset=5"} {
		if err := applyMailboxAuditCLIFlag(arg, &f); err != nil {
			t.Fatalf("applyMailboxAuditCLIFlag(%q): %v", arg, err)
		}
	}
	if f.Target != "shared@example.com" || f.Actor != "bob@example.com" || f.ActorType != "delegate" {
		t.Fatalf("unexpected identity filter: %+v", f)
	}
	if f.Limit != 25 || f.Offset != 5 {
		t.Fatalf("unexpected pagination filter: %+v", f)
	}
	cfg := directory.DefaultMailboxAuditSettings()
	if err := applyMailboxAuditSettingFlag("--owner-access=true", &cfg); err != nil || !cfg.OwnerAccess {
		t.Fatalf("owner-access parse failed: err=%v cfg=%+v", err, cfg)
	}
}

func assertMailboxAuditCLIRejects(t *testing.T) {
	t.Helper()
	var f directory.AuditFilter
	if err := applyMailboxAuditCLIFlag("--bogus=1", &f); err == nil {
		t.Fatal("expected unknown search flag rejected")
	}
	cfg := directory.DefaultMailboxAuditSettings()
	if err := applyMailboxAuditSettingFlag("--owner-read=nope", &cfg); err == nil {
		t.Fatal("expected invalid boolean rejected")
	}
}
