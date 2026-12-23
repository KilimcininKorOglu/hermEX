package directory

import (
	"database/sql"
	"testing"
	"time"
)

func TestIPDefenseEscalationAllowlistAndPrune(t *testing.T) {
	// Source: approved IP defense spec requiring progressive bans (step1->step2->step3), allowlist > ban precedence, loopback refusal, and IPv6 /64 keying.
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	resetIPDefenseTables(t, d, db)
	t.Cleanup(func() { resetIPDefenseTables(t, d, db) })

	assertIPDefenseKeyingAndValidation(t, d)
	assertIPDefenseEscalation(t, d)
	assertIPDefenseAllowlistOverrides(t, d)
}

func resetIPDefenseTables(t *testing.T, d *SQLDirectory, db interface {
	Exec(string, ...any) (sql.Result, error)
}) {
	t.Helper()
	for _, stmt := range []string{
		"DELETE FROM ip_defense_bans",
		"DELETE FROM ip_defense_allowlist",
		"DELETE FROM ip_defense_counters",
		"DELETE FROM ip_defense_events",
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	mustNoErr(t, "reset settings", d.SetIPDefenseSettings(DefaultIPDefenseSettings()))
}

func assertIPDefenseKeyingAndValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if got := ClientKeyForIP("2001:db8:abcd:0012::ff01"); got != "2001:db8:abcd:12::/64" {
		t.Fatalf("IPv6 client key = %q, want 2001:db8:abcd:12::/64", got)
	}
	if got := ClientKeyForIP("203.0.113.5:2525"); got != "203.0.113.5" {
		t.Fatalf("IPv4 client key = %q, want 203.0.113.5", got)
	}
	if _, err := d.UpsertIPDefenseBan(IPDefenseBan{Target: "127.0.0.1", Reason: "must fail"}); err == nil {
		t.Fatal("expected loopback ban to be refused")
	}
	bad := DefaultIPDefenseSettings()
	bad.BanStep2Seconds = bad.BanStep1Seconds - 1
	if err := d.SetIPDefenseSettings(bad); err == nil {
		t.Fatal("expected non-monotonic ban steps to be rejected")
	}
}

func assertIPDefenseEscalation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cfg := DefaultIPDefenseSettings()
	cfg.AuthFailThreshold = 2
	cfg.BanStep1Seconds = 60
	cfg.BanStep2Seconds = 180
	cfg.BanStep3Seconds = 600
	cfg.WindowSeconds = 600
	mustNoErr(t, "save cfg", d.SetIPDefenseSettings(cfg))

	now := time.Now().UTC().Unix()
	target := "203.0.113.44"
	mustDeleteTarget(t, d, target)
	r1, err := d.RecordIPDefenseFailure(IPDefenseKindAuthFail, "imap", target, "alice@test", now)
	mustNoErr(t, "fail1", err)
	if r1.Banned || r1.HitCount != 1 {
		t.Fatalf("unexpected r1: %+v", r1)
	}
	r2, err := d.RecordIPDefenseFailure(IPDefenseKindAuthFail, "pop3", target, "alice@test", now+1)
	mustNoErr(t, "fail2", err)
	if !r2.Banned || r2.EscalationLevel != 1 || r2.ExpiresAt != now+1+60 {
		t.Fatalf("unexpected step1 ban: %+v", r2)
	}
	// Repeat offense after step1 expires inside escalation window must escalate to step2.
	later := now + 700
	r3, err := d.RecordIPDefenseFailure(IPDefenseKindAuthFail, "smtp", target, "bob@test", later)
	mustNoErr(t, "fail3", err)
	if r3.Banned {
		t.Fatalf("unexpected early ban on reset window: %+v", r3)
	}
	r4, err := d.RecordIPDefenseFailure(IPDefenseKindAuthFail, "webmail", target, "bob@test", later+1)
	mustNoErr(t, "fail4", err)
	if !r4.Banned || r4.EscalationLevel != 2 || r4.ExpiresAt != later+1+180 {
		t.Fatalf("unexpected step2 escalation: %+v", r4)
	}
	mustDeleteTarget(t, d, target)
}

func assertIPDefenseAllowlistOverrides(t *testing.T, d *SQLDirectory) {
	t.Helper()
	entry, err := d.CreateIPDefenseAllowEntry(IPDefenseAllowEntry{Target: "198.51.100.0/24", Note: "office", CreatedBy: "test"})
	mustNoErr(t, "create allow", err)
	t.Cleanup(func() {
		if deleted, dErr := d.DeleteIPDefenseAllowEntry(entry.ID); dErr != nil || !deleted {
			t.Errorf("cleanup allowlist: deleted=%v err=%v", deleted, dErr)
		}
	})
	res, err := d.RecordIPDefenseFailure(IPDefenseKindAuthFail, "smtp", "198.51.100.77", "u@test", time.Now().UTC().Unix())
	mustNoErr(t, "allowlisted fail", err)
	if !res.Exempt || res.ExemptReason != "allowlist" || res.Banned {
		t.Fatalf("expected allowlist exemption, got %+v", res)
	}
}

func mustDeleteTarget(t *testing.T, d *SQLDirectory, target string) {
	t.Helper()
	if _, _, err := d.DeleteIPDefenseBanByTarget(target); err != nil {
		t.Fatalf("delete ban %s: %v", target, err)
	}
}
