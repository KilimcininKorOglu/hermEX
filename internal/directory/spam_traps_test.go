package directory

import (
	"strings"
	"testing"
	"time"
)

func TestSpamTrapValidationAndHelpers(t *testing.T) {
	def := DefaultSpamTrapSettings()
	if !def.Enabled || def.DefaultSMTPAction != SpamTrapActionSink || !def.ProtectFreeProviders {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	assertBadSpamTrapSettings(t)
	if !IsSpamTrapFreeProvider("gmail.com") || IsSpamTrapFreeProvider("corp.example") {
		t.Fatalf("unexpected free provider classification")
	}
	if !IsSpamTrapIPExempt("127.0.0.1", nil) || !IsSpamTrapIPExempt("10.0.5.9", []string{"10.0.0.0/8"}) {
		t.Fatalf("expected loopback and CIDR exempt")
	}
	if IsSpamTrapIPExempt("198.51.100.1", []string{"10.0.0.0/8"}) {
		t.Fatalf("unexpected exempt for public IP")
	}
}

func assertBadSpamTrapSettings(t *testing.T) {
	t.Helper()
	badCases := []SpamTrapSettings{
		withAction(DefaultSpamTrapSettings(), "drop"),
		withBayesWeight(DefaultSpamTrapSettings(), 0),
		withBayesWeight(DefaultSpamTrapSettings(), 9),
		withExemptIPs(DefaultSpamTrapSettings(), []string{"not-an-ip"}),
		withExemptDomains(DefaultSpamTrapSettings(), []string{"user@bad.test"}),
	}
	for i := range badCases {
		if _, err := ValidateSpamTrapSettings(badCases[i]); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
}

func withAction(s SpamTrapSettings, a string) SpamTrapSettings {
	s.DefaultSMTPAction = a
	return s
}

func withBayesWeight(s SpamTrapSettings, w int) SpamTrapSettings {
	s.BayesWeight = w
	return s
}

func withExemptIPs(s SpamTrapSettings, ips []string) SpamTrapSettings {
	s.ExemptIPs = ips
	return s
}

func withExemptDomains(s SpamTrapSettings, doms []string) SpamTrapSettings {
	s.ExemptDomains = doms
	return s
}

func TestSpamTrapCRUDCollisionsAndPrune(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "trap.test")
	seedUser(t, d, root, "alice@trap.test", "secret-pw1")

	assertSpamTrapCollisions(t, d)
	trap := mustCreateSpamTrap(t, d, "honey@trap.test")
	assertSpamTrapUpdateLookup(t, d, trap)
	assertSpamTrapHitsAndBlocks(t, d, trap)
	assertSpamTrapPruneAndDelete(t, d, trap)
}

func assertSpamTrapCollisions(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateSpamTrap(SpamTrap{Address: "alice@trap.test", Enabled: true}); err == nil {
		t.Fatal("expected collision error for existing account")
	}
	if _, err := d.CreateSpamTrap(SpamTrap{Address: "missing@unknown.test", Enabled: true}); err == nil {
		t.Fatal("expected error for unknown domain")
	}
	if _, err := d.CreateSpamTrap(SpamTrap{Address: "bad", Enabled: true}); err == nil {
		t.Fatal("expected error for malformed email")
	}
}

func mustCreateSpamTrap(t *testing.T, d *SQLDirectory, addr string) SpamTrap {
	t.Helper()
	trap, err := d.CreateSpamTrap(SpamTrap{
		Address: strings.ToUpper(addr), TrapType: SpamTrapTypePristine,
		SMTPAction: SpamTrapActionSink, Enabled: true, Note: "seed", CreatedBy: "test",
	})
	mustNoErr(t, "CreateSpamTrap", err)
	wantEq(t, "normalized address", trap.Address, strings.ToLower(addr))
	if err := d.CreateAlias(addr, "alice@trap.test"); err == nil {
		t.Fatal("expected alias creation over spam trap to fail")
	}
	if _, err := d.CreateUser(addr, "secret-pw1", t.TempDir()); err == nil {
		t.Fatal("expected user creation over spam trap to fail")
	}
	return trap
}

func assertSpamTrapUpdateLookup(t *testing.T, d *SQLDirectory, trap SpamTrap) {
	t.Helper()
	got, found, err := d.LookupActiveSpamTrap(trap.Address)
	mustNoErr(t, "LookupActiveSpamTrap", err)
	if !found || got.ID != trap.ID {
		t.Fatalf("expected active trap match, got found=%v id=%d", found, got.ID)
	}
	trap.Enabled = false
	trap.SMTPAction = SpamTrapActionReject
	upd, ok, err := d.UpdateSpamTrap(trap)
	mustNoErr(t, "UpdateSpamTrap", err)
	if !ok || upd.Enabled || upd.SMTPAction != SpamTrapActionReject {
		t.Fatalf("unexpected updated trap: ok=%v %+v", ok, upd)
	}
	_, found, err = d.LookupActiveSpamTrap(trap.Address)
	mustNoErr(t, "LookupActiveSpamTrap disabled", err)
	if found {
		t.Fatal("disabled trap must not match LookupActiveSpamTrap")
	}
}

func assertSpamTrapHitsAndBlocks(t *testing.T, d *SQLDirectory, trap SpamTrap) {
	t.Helper()
	now := time.Now().UTC().Unix()
	hitID, err := d.RecordSpamTrapHit(SpamTrapHit{
		TrapID: trap.ID, DomainID: trap.DomainID, TrapAddress: trap.Address,
		TrapType: trap.TrapType, RemoteIP: "198.51.100.5", MailFrom: "bot@evil.invalid",
		SenderDomain: "evil.invalid", BodySHA256: strings.Repeat("a", 64),
		SMTPAction: SpamTrapActionSink, BayesTrained: true, DomainBlocked: true, OccurredAt: now,
	})
	mustNoErr(t, "RecordSpamTrapHit", err)
	if hitID <= 0 {
		t.Fatal("expected positive hit id")
	}
	dup, err := d.HasRecentSpamTrapBodyHash(strings.Repeat("a", 64), now-60)
	mustNoErr(t, "HasRecentSpamTrapBodyHash", err)
	if !dup {
		t.Fatal("expected recent body sha256 match")
	}
	cntIP, err := d.CountRecentSpamTrapHitsByIP("198.51.100.5", now-60)
	mustNoErr(t, "CountRecentSpamTrapHitsByIP", err)
	wantEq(t, "ip hit count", cntIP, 1)
	cntDom, err := d.CountRecentSpamTrapHitsBySenderDomain("evil.invalid", now-60)
	mustNoErr(t, "CountRecentSpamTrapHitsBySenderDomain", err)
	wantEq(t, "domain hit count", cntDom, 1)
	mustNoErr(t, "UpsertSpamTrapBlockedIP", d.UpsertSpamTrapBlockedIP(SpamTrapBlockedIP{
		IP: "198.51.100.5", Reason: "trap", HitCount: 1, FirstHitAt: now, LastHitAt: now, ExpiresAt: now - 5,
	}))
	if _, blocked, bErr := d.IsSpamTrapIPBlocked("198.51.100.5", now); bErr != nil || blocked {
		t.Fatalf("expired IP must not be blocked: err=%v blocked=%v", bErr, blocked)
	}
	mustNoErr(t, "UpsertSpamTrapBlockedIP active", d.UpsertSpamTrapBlockedIP(SpamTrapBlockedIP{
		IP: "198.51.100.9", Reason: "trap", HitCount: 1, FirstHitAt: now, LastHitAt: now, ExpiresAt: now + 3600,
	}))
	if _, blocked, bErr := d.IsSpamTrapIPBlocked("198.51.100.9", now); bErr != nil || !blocked {
		t.Fatalf("active IP must be blocked: err=%v blocked=%v", bErr, blocked)
	}
	stats, err := d.GetSpamTrapStats(true, nil, now-3600)
	mustNoErr(t, "GetSpamTrapStats", err)
	wantEq(t, "stats recent hits", stats.RecentHits, int64(1))
	wantEq(t, "stats active blocked", stats.ActiveBlockedIP, int64(1))
}

func assertSpamTrapPruneAndDelete(t *testing.T, d *SQLDirectory, trap SpamTrap) {
	t.Helper()
	now := time.Now().UTC().Unix()
	exp, pruned, err := d.PruneSpamTrapData(now, now+10)
	mustNoErr(t, "PruneSpamTrapData", err)
	wantEq(t, "expired ip pruned", exp, int64(1))
	wantEq(t, "hits pruned", pruned, int64(1))
	deleted, err := d.DeleteSpamTrap(trap.ID)
	mustNoErr(t, "DeleteSpamTrap", err)
	wantEq(t, "deleted trap", deleted, true)
	delIP, err := d.DeleteSpamTrapBlockedIP("198.51.100.9")
	mustNoErr(t, "DeleteSpamTrapBlockedIP", err)
	wantEq(t, "deleted ip", delIP, true)
}
