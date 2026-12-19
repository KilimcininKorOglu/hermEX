package directory

import (
	"testing"
	"time"
)

func setupExpiringGrantTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	dir := setupWebhookTestDir(t)
	cleanExpiringGrantTables(t, dir)
	t.Cleanup(func() { cleanExpiringGrantTables(t, dir) })
	return dir
}

func cleanExpiringGrantTables(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	for _, stmt := range []string{
		`DELETE FROM expiring_grants`,
		`DELETE FROM forwards`,
		`DELETE FROM expiring_grant_settings`,
	} {
		if _, err := dir.db.Exec(stmt); err != nil {
			t.Fatalf("clean expiring grant table (%s): %v", stmt, err)
		}
	}
	if _, err := dir.db.Exec(`INSERT INTO expiring_grant_settings (id, notifications_enabled, pre_expiry_warning_hours, max_forward_days, max_delegate_days, require_expiry_external_forward, allow_user_self_forward, allow_user_external_forward, updated_at, updated_by) VALUES (1, 1, 24, 0, 0, 0, 1, 0, 0, '')`); err != nil {
		t.Fatalf("reset expiring_grant_settings: %v", err)
	}
}

func seedExpiringUser(t *testing.T, dir *SQLDirectory, domain, user string) {
	t.Helper()
	if _, err := dir.CreateDomain(domain, "/tmp/"+domain); err != nil {
		t.Fatalf("CreateDomain(%s): %v", domain, err)
	}
	if _, err := dir.CreateUser(user, "StrongPass123!", "/tmp/"+user); err != nil {
		t.Fatalf("CreateUser(%s): %v", user, err)
	}
}

func TestExpiringGrantSettingsAndPolicyValidation(t *testing.T) {
	dir := setupExpiringGrantTestDir(t)
	def, err := dir.GetExpiringGrantSettings()
	if err != nil {
		t.Fatalf("GetExpiringGrantSettings: %v", err)
	}
	if !def.NotificationsEnabled || def.PreExpiryWarningHours != 24 || def.AllowUserExternalForward {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	bad := def
	bad.PreExpiryWarningHours = MaxPreExpiryWarningHours + 1
	if err := dir.SetExpiringGrantSettings(bad, "sys"); err == nil {
		t.Fatalf("expected oversized warning hours to be rejected")
	}
	kept, kErr := dir.GetExpiringGrantSettings()
	if kErr != nil || kept.PreExpiryWarningHours != 24 {
		t.Fatalf("rejected update mutated settings: %+v err=%v", kept, kErr)
	}
	assertExpiringPolicyGuards(t)
}

func assertExpiringPolicyGuards(t *testing.T) {
	t.Helper()
	now := time.Now().UTC().Unix()
	pol := ExpiringGrantSettings{
		PreExpiryWarningHours:        12,
		MaxForwardDays:               7,
		MaxDelegateDays:              3,
		RequireExpiryExternalForward: true,
		AllowUserSelfForward:         true,
		AllowUserExternalForward:     false,
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeForward, true, now+3600, now, true); err == nil {
		t.Fatalf("expected self-service external forward refusal")
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeForward, true, 0, now, false); err == nil {
		t.Fatalf("expected external forward without expiry refusal")
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeForward, false, now+8*86400, now, false); err == nil {
		t.Fatalf("expected forward exceeding max days refusal")
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeDelegate, false, now-10, now, false); err == nil {
		t.Fatalf("expected past expiry refusal")
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeDelegate, false, now+4*86400, now, false); err == nil {
		t.Fatalf("expected delegate exceeding max days refusal")
	}
	if err := ValidateExpiringGrantPolicy(pol, GrantTypeForward, false, now+2*86400, now, true); err != nil {
		t.Fatalf("valid internal forward rejected: %v", err)
	}
}

func TestExpiringForwardImmediateCutoffAndReplaceSafety(t *testing.T) {
	dir := setupExpiringGrantTestDir(t)
	seedExpiringUser(t, dir, "exptest.local", "alice@exptest.local")
	now := time.Now().UTC().Unix()
	mustSetForward(t, dir, "alice@exptest.local", ForwardCC, "bob@exptest.local", now-5, "vacation")
	if _, has, gErr := dir.GetForward("alice@exptest.local"); gErr != nil || has {
		t.Fatalf("expired forward must not be returned by GetForward: has=%v err=%v", has, gErr)
	}
	mustSetForward(t, dir, "alice@exptest.local", ForwardRedirect, "carol@exptest.local", now+3600, "replacement")
	cleared, cErr := dir.ClearForwardIfMatches("alice@exptest.local", "bob@exptest.local", now-5)
	if cErr != nil || cleared {
		t.Fatalf("stale clear must not remove replacement forward: cleared=%v err=%v", cleared, cErr)
	}
	assertActiveForward(t, dir, "alice@exptest.local", "carol@exptest.local", "replacement")
}

func mustSetForward(t *testing.T, dir *SQLDirectory, owner string, ft int, dest string, exp int64, note string) {
	t.Helper()
	ok, err := dir.SetForwardWithOptions(owner, ft, dest, ForwardOptions{ExpiresAt: exp, Note: note, CreatedBy: "sys@exptest.local"})
	if err != nil || !ok {
		t.Fatalf("SetForwardWithOptions(%s -> %s): ok=%v err=%v", owner, dest, ok, err)
	}
}

func assertActiveForward(t *testing.T, dir *SQLDirectory, owner, wantDest, wantNote string) {
	t.Helper()
	fi, has, gErr := dir.GetForward(owner)
	if gErr != nil || !has || fi.Destination != wantDest || fi.Note != wantNote {
		t.Fatalf("unexpected active forward: %+v has=%v err=%v", fi, has, gErr)
	}
}

func TestExpiringGrantLifecycleExtendAndExpiryCheck(t *testing.T) {
	dir := setupExpiringGrantTestDir(t)
	seedExpiringUser(t, dir, "exptest2.local", "owner@exptest2.local")
	now := time.Now().UTC().Unix()
	g, err := dir.UpsertExpiringGrant(ExpiringGrant{
		OwnerUsername: "owner@exptest2.local", GrantType: GrantTypeSendAs,
		Target: "temp@exptest2.local", Reason: "coverage", ExpiresAt: now + 1800,
		CreatedBy: "admin@exptest2.local",
	})
	if err != nil || g.ID <= 0 {
		t.Fatalf("UpsertExpiringGrant: %+v err=%v", g, err)
	}
	assertGrantPreNotifyAndExtend(t, dir, g.ID, now)
	assertGrantExpireState(t, dir, g.ID, now)
}

func assertGrantPreNotifyAndExtend(t *testing.T, dir *SQLDirectory, id, now int64) {
	t.Helper()
	warnList, wErr := dir.ListPreExpiryWarningGrants(now, now+3600, 20)
	if wErr != nil || len(warnList) != 1 || warnList[0].ID != id {
		t.Fatalf("expected pre-expiry warning row: %+v err=%v", warnList, wErr)
	}
	if err := dir.MarkExpiringGrantPreNotified(id, now); err != nil {
		t.Fatal(err)
	}
	if _, _, sErr := dir.ExtendExpiringGrant(id, now+600, now); sErr == nil {
		t.Fatalf("expected shorten attempt to fail")
	}
	ext, ok, eErr := dir.ExtendExpiringGrant(id, now+7200, now)
	if eErr != nil || !ok || ext.PreNotifiedAt != 0 || ext.ExpiresAt != now+7200 {
		t.Fatalf("ExtendExpiringGrant failed: %+v ok=%v err=%v", ext, ok, eErr)
	}
}

func assertGrantExpireState(t *testing.T, dir *SQLDirectory, id, now int64) {
	t.Helper()
	expired, xErr := dir.IsGrantExpired("owner@exptest2.local", GrantTypeSendAs, "temp@exptest2.local", now+7201)
	if xErr != nil || !expired {
		t.Fatalf("expected IsGrantExpired=true past expiry: expired=%v err=%v", expired, xErr)
	}
	if err := dir.MarkExpiringGrantExpired(id, now+7201, true); err != nil {
		t.Fatal(err)
	}
	got, found, gErr := dir.GetExpiringGrant(id)
	if gErr != nil || !found || got.Status != GrantStatusExpired || got.ExpiredNotifiedAt == 0 {
		t.Fatalf("unexpected expired record: %+v found=%v err=%v", got, found, gErr)
	}
}
