package directory

import (
	"database/sql"
	"strconv"
	"testing"
	"time"
)

func openOffboardTestDir(t *testing.T) (*SQLDirectory, *sql.DB) {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	t.Cleanup(func() { cleanTables(t, db) })
	return d, db
}

func TestOffboardingRevokeAdminAndClear2FAPush(t *testing.T) {
	// Source: user decision requiring atomic removal of admin/RBAC/JIT grants and 2FA/WebAuthn/push records.
	d, db := openOffboardTestDir(t)
	domID, err := d.CreateDomain("offdir.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	uid, err := d.CreateUser("alice@offdir.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create user", err)
	seedOffboardAdminAndSecurity(t, d, db, domID, uid, "alice@offdir.test")

	admSum, err := d.RevokeAllUserAdminAccess(uid, "alice@offdir.test", "sys@offdir.test")
	mustNoErr(t, "RevokeAllUserAdminAccess", err)
	if admSum.AdminRoles != 1 || admSum.UserRoles != 1 || admSum.JITGrants != 1 {
		t.Fatalf("unexpected admin revoke summary: %+v", admSum)
	}
	secSum, err := d.ClearAllUser2FAAndPush("alice@offdir.test")
	mustNoErr(t, "ClearAllUser2FAAndPush", err)
	if secSum.TOTPRecords != 1 || secSum.WebAuthnCreds != 1 || secSum.RecoveryCodes != 1 || secSum.MobilePushDevs != 1 {
		t.Fatalf("unexpected security clear summary: %+v", secSum)
	}
	assertOffboardClearedIdempotent(t, d, uid)
}

func seedOffboardAdminAndSecurity(t *testing.T, d *SQLDirectory, db *sql.DB, domID, uid int64, email string) {
	t.Helper()
	now := time.Now().Unix()
	mustNoErr(t, "grant admin", d.GrantAdminRole(uid, AdminDomain, domID))
	_, err := d.CreateRole("OffRole", "desc", []Permission{{Name: PermAuditReader}}, []int64{uid})
	mustNoErr(t, "create role", err)
	_, err = db.Exec(`INSERT INTO jit_grants (user_id, permission, params, reason, status, requested_by, starts_at, expires_at, created_at, updated_at) VALUES (?, 'SystemAdmin', '', 'temp', 'active', 'sys@offdir.test', ?, ?, ?, ?)`, uid, now, now+3600, now, now)
	mustNoErr(t, "seed jit", err)
	_, err = db.Exec(`INSERT INTO user_totp (user_id, secret, enabled, last_step, created_at) VALUES (?, 'SECRET', 1, 0, ?)`, uid, now)
	mustNoErr(t, "seed totp", err)
	_, err = db.Exec(`INSERT INTO user_totp_recovery (user_id, code_hash, used_at) VALUES (?, 'HASH', 0)`, uid)
	mustNoErr(t, "seed recovery", err)
	_, err = db.Exec(`INSERT INTO user_webauthn_credentials (user_id, credential_id, credential_id_hash, public_key, alg, aaguid, sign_count, name, transports, backup_eligible, backup_state, rp_id, created_at, last_used_at) VALUES (?, ?, ?, ?, -7, ?, 0, 'key', '', 0, 0, 'offdir.test', ?, 0)`, uid, []byte("cred1"), []byte("01234567890123456789012345678901"), []byte("pk"), make([]byte, 16), now)
	mustNoErr(t, "seed webauthn", err)
	_, err = db.Exec(`INSERT INTO mobile_push_devices (domain_id, username, provider, protocol, device_name, device_token, token_hash, account_id, subtopic, topic, mailboxes_json, p256dh, auth_secret, payload_mode_override, active, status, consecutive_failures, last_error, last_pushed_at, last_seen_at, created_at, updated_at) VALUES (?, ?, 'unifiedpush', 'imap', 'phone', 'tok', 'tokhash1', '', '', '', '[]', '', '', '', 1, 'active', 0, '', 0, ?, ?, ?)`, domID, email, now, now, now)
	mustNoErr(t, "seed push", err)
}

func assertOffboardClearedIdempotent(t *testing.T, d *SQLDirectory, uid int64) {
	t.Helper()
	adm2, err := d.RevokeAllUserAdminAccess(uid, "alice@offdir.test", "sys@offdir.test")
	mustNoErr(t, "second RevokeAllUserAdminAccess", err)
	if adm2.AdminRoles != 0 || adm2.UserRoles != 0 || adm2.JITGrants != 0 {
		t.Fatalf("expected idempotent zero admin revoke, got %+v", adm2)
	}
	sec2, err := d.ClearAllUser2FAAndPush("alice@offdir.test")
	mustNoErr(t, "second ClearAllUser2FAAndPush", err)
	if sec2.TOTPRecords != 0 || sec2.WebAuthnCreds != 0 || sec2.RecoveryCodes != 0 || sec2.MobilePushDevs != 0 {
		t.Fatalf("expected idempotent zero security clear, got %+v", sec2)
	}
}

func TestHideUserFromGALPreservesBits(t *testing.T) {
	// Source: offboarding hides user from GAL and resolve while preserving existing PR_ATTR_HIDDEN bits.
	d, db := openOffboardTestDir(t)
	_, err := d.CreateDomain("offgal.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	_, err = d.CreateUser("bob@offgal.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create user", err)
	_, err = d.SetUserProperties("bob@offgal.test", map[uint32]string{PropAttrHiddenMask: strconv.Itoa(int(HideFromAL))})
	mustNoErr(t, "seed HideFromAL", err)

	changed, err := d.HideUserFromGAL("bob@offgal.test", HideFromGAL|HideFromResolve)
	mustNoErr(t, "HideUserFromGAL", err)
	if !changed {
		t.Fatal("expected HideUserFromGAL to report changed=true")
	}
	var mask uint32
	mustNoErr(t, "query hide_mask", db.QueryRow(`SELECT hide_mask FROM users WHERE username = 'bob@offgal.test'`).Scan(&mask))
	want := HideFromAL | HideFromGAL | HideFromResolve
	if mask != want {
		t.Fatalf("hide_mask = %d, want %d", mask, want)
	}
	changedAgain, err := d.HideUserFromGAL("bob@offgal.test", HideFromGAL|HideFromResolve)
	mustNoErr(t, "second HideUserFromGAL", err)
	if changedAgain {
		t.Fatal("expected second HideUserFromGAL changed=false")
	}
}
