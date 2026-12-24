package directory

import (
	"errors"
	"testing"
	"time"
)

func TestSecurityCenterSettingsAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM security_center_settings`); err != nil {
		t.Fatalf("reset settings: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= 154`); err != nil {
		t.Fatalf("unmark migration 154+: %v", err)
	}
	mustNoErr(t, "re-run EnsureSchema", d.EnsureSchema())

	cfg, found, err := d.GetSecurityCenterSettings()
	mustNoErr(t, "get settings", err)
	wantEq(t, "found", found, true)
	wantEq(t, "enabled", cfg.Enabled, true)
	wantEq(t, "alert email", cfg.AlertEmailEnabled, true)
	wantEq(t, "fail threshold", cfg.SuspiciousFailThreshold, 3)
	wantEq(t, "window min", cfg.SuspiciousWindowMin, 15)
	wantEq(t, "retention days", cfg.RetentionDays, 90)
	wantEq(t, "dedup sec", cfg.DedupWindowSec, 60)

	bad := []SecurityCenterSettings{
		{SuspiciousFailThreshold: 99, SuspiciousWindowMin: 15, RetentionDays: 90, DedupWindowSec: 60},
		{SuspiciousFailThreshold: 3, SuspiciousWindowMin: 2000, RetentionDays: 90, DedupWindowSec: 60},
		{SuspiciousFailThreshold: 3, SuspiciousWindowMin: 15, RetentionDays: 9999, DedupWindowSec: 60},
		{SuspiciousFailThreshold: 3, SuspiciousWindowMin: 15, RetentionDays: 90, DedupWindowSec: 9999},
		{GeoIPMMDBPath: "/tmp/bad\x00path.mmdb", SuspiciousFailThreshold: 3, SuspiciousWindowMin: 15, RetentionDays: 90},
	}
	for _, tc := range bad {
		if err := d.SetSecurityCenterSettings(tc); !errors.Is(err, ErrInvalidSecurityCenterSettings) {
			t.Errorf("SetSecurityCenterSettings(%+v) = %v, want ErrInvalidSecurityCenterSettings", tc, err)
		}
	}
}

func TestLoginHistoryRiskDetectionDedupAndDismiss(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	_, err := d.CreateDomain("sec.test", "/tmp/sec")
	mustNoErr(t, "create domain", err)
	_, err = d.CreateUser("alice@sec.test", "StrongPass!123", "/tmp/sec/alice")
	mustNoErr(t, "create alice", err)
	_, err = d.CreateUser("bob@sec.test", "StrongPass!123", "/tmp/sec/bob")
	mustNoErr(t, "create bob", err)

	now := time.Now().Unix()
	ev1, rec1, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "webmail", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "198.51.100.10", UserAgent: "Mozilla/5.0 Chrome/120 Mac OS X", AtUnix: now - 300,
	})
	mustNoErr(t, "record first login", err)
	wantEq(t, "first recorded", rec1, true)
	wantEq(t, "first not new device", ev1.IsNewDevice, false)
	wantEq(t, "first location fallback", ev1.LocationLabel, "public")

	_, dupRec, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "webmail", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "198.51.100.20", UserAgent: "Mozilla/5.0 Chrome/120 Mac OS X", AtUnix: now - 280,
	})
	mustNoErr(t, "dedup same /24", err)
	wantEq(t, "dedup skipped", dupRec, false)

	for i := 0; i < 3; i++ {
		_, _, fErr := d.RecordLoginEvent(LoginEventInput{
			Email: "alice@sec.test", Protocol: "imap", AuthMethod: "password",
			Outcome: LoginOutcomeFailure, ClientIP: "203.0.113.99", AtUnix: now - 60 + int64(i),
		})
		mustNoErr(t, "record fail", fErr)
	}
	ev2, rec2, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "imap", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "203.0.113.99", UserAgent: "Thunderbird/128", AtUnix: now - 30,
	})
	mustNoErr(t, "record suspicious new device", err)
	wantEq(t, "second recorded", rec2, true)
	wantEq(t, "new device flagged", ev2.IsNewDevice, true)
	wantEq(t, "suspicious flagged", ev2.IsSuspicious, true)
	wantEq(t, "alert reason", ev2.AlertReason, "new_device_after_failures")

	crossDismiss, err := d.DismissLoginAlerts("bob@sec.test", ev2.ID)
	mustNoErr(t, "cross dismiss", err)
	wantEq(t, "bob cannot dismiss alice alert", crossDismiss, int64(0))
	ownDismiss, err := d.DismissLoginAlerts("alice@sec.test", ev2.ID)
	mustNoErr(t, "own dismiss", err)
	wantEq(t, "alice dismisses own alert", ownDismiss, int64(1))
	purged, err := d.PurgeOldLoginHistory(now - 200)
	mustNoErr(t, "purge old", err)
	wantEq(t, "purged first row", purged, int64(1))
}

func TestRevokeAllUserAccessAndPrefs(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	_, err := d.CreateDomain("sec.test", "/tmp/sec")
	mustNoErr(t, "create domain", err)
	aliceID, err := d.CreateUser("alice@sec.test", "StrongPass!123", "/tmp/sec/alice")
	mustNoErr(t, "create alice", err)
	now := time.Now().Unix()

	mustNoErr(t, "wm keep", d.CreateWebmailSession(WebmailSession{Jti: "keep", Email: "alice@sec.test", CreatedAt: now, LastActive: now, ExpiresAt: now + 3600}))
	mustNoErr(t, "wm drop", d.CreateWebmailSession(WebmailSession{Jti: "drop", Email: "alice@sec.test", CreatedAt: now, LastActive: now, ExpiresAt: now + 3600}))
	mustNoErr(t, "adm", d.CreateAdminSession(AdminSession{Jti: "adm1", Login: "alice@sec.test", CreatedAt: now, ExpiresAt: now + 3600}))
	_, err = d.CreateAppPassword("alice@sec.test", "Phone")
	mustNoErr(t, "app pw", err)
	if _, err := db.Exec(`INSERT INTO oauth_grants (user_id, client_id, scopes, expires_at, created_at, revoked) VALUES (?, 'c1', 'imap', ?, ?, 0)`, aliceID, now+3600, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_mcp_tokens (user_id, name, token_prefix, token_hash, scopes, created_at, expires_at, last_used_at) VALUES (?, 'AI', 'hxumcp_a', 'hash_a', 'mcp:mail.read', ?, ?, 0)`, aliceID, now, now+3600); err != nil {
		t.Fatal(err)
	}

	mustNoErr(t, "disable email alerts", d.SetUserSecurityEmailAlerts("alice@sec.test", false))
	pref, err := d.GetUserSecurityEmailAlerts("alice@sec.test")
	mustNoErr(t, "get email alerts", err)
	wantEq(t, "email alerts disabled", pref, false)

	sum, err := d.RevokeAllUserAccess("alice@sec.test", "keep")
	mustNoErr(t, "revoke all keep current", err)
	wantEq(t, "wm revoked", sum.WebmailSessions, int64(1))
	wantEq(t, "adm revoked", sum.AdminSessions, int64(1))
	wantEq(t, "oauth revoked", sum.OAuthGrants, int64(1))
	wantEq(t, "app pw revoked", sum.AppPasswords, int64(1))
	wantEq(t, "mcp revoked", sum.UserMCPTokens, int64(1))
	stillActive, err := d.WebmailSessionActive("keep", now)
	mustNoErr(t, "keep session active", err)
	wantEq(t, "keep remains active", stillActive, true)

	sum2, err := d.RevokeAllUserAccess("alice@sec.test", "")
	mustNoErr(t, "revoke all incl current", err)
	wantEq(t, "final wm revoked", sum2.WebmailSessions, int64(1))
}

func TestLoginHistoryAfterFailuresScopedByProtocolAndIPPrefix(t *testing.T) {
	// Source: security alert noise bug where external SMTP brute force triggered after_failures on legitimate EAS syncs.
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	seedSecCenterFixture(t, d)
	now := time.Now().Unix()
	recordKnownEASLogin(t, d, now-300)
	recordFailures(t, d, "alice@sec.test", "smtp", "85.155.15.149", now-60, 4)

	evEAS, recEAS, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "eas", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "52.97.246.213", UserAgent: "Outlook-iOS-Android/1.0", AtUnix: now,
	})
	mustNoErr(t, "record eas after smtp fails", err)
	wantEq(t, "eas recorded", recEAS, true)
	wantEq(t, "eas not suspicious", evEAS.IsSuspicious, false)
	wantEq(t, "eas alert reason empty", evEAS.AlertReason, "")

	assertCrossProtocolAndSamePrefixChecks(t, d, now)
}

func seedSecCenterFixture(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.CreateDomain("sec.test", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateUser("alice@sec.test", "StrongPass!123", t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func recordKnownEASLogin(t *testing.T, d *SQLDirectory, atUnix int64) {
	t.Helper()
	ev, rec, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "eas", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "52.97.246.213", UserAgent: "Outlook-iOS-Android/1.0", AtUnix: atUnix,
	})
	mustNoErr(t, "record baseline eas", err)
	wantEq(t, "baseline recorded", rec, true)
	wantEq(t, "baseline ip prefix", ev.IPPrefix, "52.97.246.0/24")
}

func recordFailures(t *testing.T, d *SQLDirectory, email, proto, ip string, startUnix int64, count int) {
	t.Helper()
	for i := range count {
		ev, rec, err := d.RecordLoginEvent(LoginEventInput{
			Email: email, Protocol: proto, AuthMethod: "password",
			Outcome: LoginOutcomeFailure, ClientIP: ip, AtUnix: startUnix + int64(i),
		})
		mustNoErr(t, "record failure", err)
		wantEq(t, "failure recorded", rec, true)
		wantEq(t, "failure outcome", ev.Outcome, LoginOutcomeFailure)
	}
}

func assertCrossProtocolAndSamePrefixChecks(t *testing.T, d *SQLDirectory, now int64) {
	t.Helper()
	// Same IP prefix on a different protocol must not mark known EAS suspicious.
	recordFailures(t, d, "alice@sec.test", "imap", "52.97.246.213", now+10, 3)
	evDiffProto, recDiffProto, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "eas", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "52.97.246.213", UserAgent: "Outlook-iOS-Android/1.0", AtUnix: now + 90,
	})
	mustNoErr(t, "record eas after imap fails same ip", err)
	wantEq(t, "diff proto recorded", recDiffProto, true)
	wantEq(t, "diff proto not suspicious", evDiffProto.IsSuspicious, false)

	// Same protocol and same IP prefix must still flag suspicious.
	recordFailures(t, d, "alice@sec.test", "eas", "52.97.246.213", now+120, 3)
	evSame, recSame, err := d.RecordLoginEvent(LoginEventInput{
		Email: "alice@sec.test", Protocol: "eas", AuthMethod: "password",
		Outcome: LoginOutcomeSuccess, ClientIP: "52.97.246.213", UserAgent: "Outlook-iOS-Android/1.0", AtUnix: now + 180,
	})
	mustNoErr(t, "record eas after eas fails same ip", err)
	wantEq(t, "same proto+prefix recorded", recSame, true)
	wantEq(t, "same proto+prefix suspicious", evSame.IsSuspicious, true)
	wantEq(t, "same proto+prefix alert reason", evSame.AlertReason, "after_failures")
	wantEq(t, "curl device label", loginDeviceLabel("eas", "curl/8.23.0"), "curl")
}
