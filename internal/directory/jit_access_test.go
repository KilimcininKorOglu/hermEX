package directory

import (
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"
)

func seedJITUser(t *testing.T, d *SQLDirectory, email string) int64 {
	t.Helper()
	uid, err := d.CreateUser(email, "StrongPass!123", "/tmp/"+email)
	mustNoErr(t, "create user "+email, err)
	return uid
}

// TestJITSettingsDefaultsAndValidation verifies migration 153 default policy
// row, idempotent EnsureSchema re-run, and guardrail validation bounds.
func TestJITSettingsDefaultsAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM jit_access_settings`); err != nil {
		t.Fatalf("reset jit_access_settings: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= 153`); err != nil {
		t.Fatalf("unmark migration 153+: %v", err)
	}
	mustNoErr(t, "re-run EnsureSchema", d.EnsureSchema())

	cfg, found, err := d.GetJITAccessSettings()
	mustNoErr(t, "get default jit settings", err)
	wantEq(t, "default row found", found, true)
	wantEq(t, "enabled", cfg.Enabled, true)
	wantEq(t, "default duration", cfg.DefaultDurationMin, 60)
	wantEq(t, "max duration", cfg.MaxDurationMin, 240)
	wantEq(t, "min reason len", cfg.MinReasonLen, 10)
	wantEq(t, "require approval", cfg.RequireApproval, false)
	wantEq(t, "notify enabled", cfg.NotifyEnabled, true)
	wantDefaultPerms := []string{PermComplianceAdmin, PermDiscoveryManagement, PermSystemAdmin}
	if !slices.Equal(cfg.AllowedPermissions, wantDefaultPerms) {
		t.Fatalf("allowed permissions = %v, want %v", cfg.AllowedPermissions, wantDefaultPerms)
	}

	assertInvalidJITSettingsRejected(t, d)
	if _, err := db.Exec(`SELECT 1 FROM jit_eligibilities LIMIT 1`); err != nil {
		t.Fatalf("jit_eligibilities table missing: %v", err)
	}
	if _, err := db.Exec(`SELECT 1 FROM jit_grants LIMIT 1`); err != nil {
		t.Fatalf("jit_grants table missing: %v", err)
	}
}

func assertInvalidJITSettingsRejected(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cases := []struct {
		name string
		cfg  JITAccessSettings
	}{
		{"max too high", JITAccessSettings{DefaultDurationMin: 60, MaxDurationMin: 1441, MinReasonLen: 10}},
		{"max too low", JITAccessSettings{DefaultDurationMin: 5, MaxDurationMin: 4, MinReasonLen: 10}},
		{"default above max", JITAccessSettings{DefaultDurationMin: 120, MaxDurationMin: 60, MinReasonLen: 10}},
		{"min reason too high", JITAccessSettings{DefaultDurationMin: 60, MaxDurationMin: 240, MinReasonLen: 201}},
		{"unknown permission", JITAccessSettings{DefaultDurationMin: 60, MaxDurationMin: 240, MinReasonLen: 10, AllowedPermissions: []string{"RootGodMode"}}},
	}
	for _, tc := range cases {
		err := d.SetJITAccessSettings(tc.cfg)
		if !errors.Is(err, ErrInvalidJITSettings) {
			t.Errorf("%s: err = %v, want ErrInvalidJITSettings", tc.name, err)
		}
	}
}

// TestJITDirectGrantAndImmediateExpiry verifies direct elevation takes effect
// immediately in EffectivePermissions, rejects guardrail violations, and drops
// out of EffectivePermissions as soon as expires_at passes even before sweep.
func TestJITDirectGrantAndImmediateExpiry(t *testing.T) {
	d, db := freshDirectory(t)
	_, err := d.CreateDomain("jit.test", "/tmp/jit")
	mustNoErr(t, "create domain", err)
	uid := seedJITUser(t, d, "alice@jit.test")

	assertDirectJITRejections(t, d, uid)

	g, err := d.CreateDirectJITGrant(uid, Permission{Name: PermComplianceAdmin}, 30, "INC-1001 compliance review", "admin@jit.test")
	mustNoErr(t, "create direct jit grant", err)
	wantEq(t, "direct grant status", g.Status, JITStatusActive)

	perms, err := d.EffectivePermissions(uid)
	mustNoErr(t, "effective perms active", err)
	wantEq(t, "has ComplianceAdmin", hasPerm(perms, PermComplianceAdmin, ""), true)
	ids, err := d.ActiveJITGrantIDsForUser(uid, time.Now().Unix())
	mustNoErr(t, "active grant ids", err)
	if !slices.Equal(ids, []int64{g.ID}) {
		t.Fatalf("active ids = %v, want [%d]", ids, g.ID)
	}

	past := time.Now().Unix() - 5
	_, err = db.Exec(`UPDATE jit_grants SET expires_at = ? WHERE id = ?`, past, g.ID)
	mustNoErr(t, "backdate expires_at", err)

	perms, err = d.EffectivePermissions(uid)
	mustNoErr(t, "effective perms after expiry", err)
	wantEq(t, "ComplianceAdmin dropped before sweep", hasPerm(perms, PermComplianceAdmin, ""), false)
	ids, err = d.ActiveJITGrantIDsForUser(uid, time.Now().Unix())
	mustNoErr(t, "active ids after expiry", err)
	wantEq(t, "active ids count after expiry", len(ids), 0)

	expired, err := d.ExpireDueJITGrants(time.Now().Unix(), 50)
	mustNoErr(t, "expire due grants", err)
	wantEq(t, "expired count", len(expired), 1)
	wantEq(t, "expired status", expired[0].Status, JITStatusExpired)
	mustNoErr(t, "mark notified", d.MarkJITGrantExpiredNotified(g.ID, time.Now().Unix()))
}

func assertDirectJITRejections(t *testing.T, d *SQLDirectory, uid int64) {
	t.Helper()
	_, err := d.CreateDirectJITGrant(uid, Permission{Name: PermAuditReader}, 30, "INC-1000 disallowed role", "admin@jit.test")
	if !errors.Is(err, ErrJITPermissionDisallowed) {
		t.Fatalf("disallowed perm err = %v, want ErrJITPermissionDisallowed", err)
	}
	_, err = d.CreateDirectJITGrant(uid, Permission{Name: PermComplianceAdmin}, 30, "short", "admin@jit.test")
	if !errors.Is(err, ErrJITReasonTooShort) {
		t.Fatalf("short reason err = %v, want ErrJITReasonTooShort", err)
	}
	_, err = d.CreateDirectJITGrant(uid, Permission{Name: PermComplianceAdmin}, 500, "INC-1000 too long duration", "admin@jit.test")
	if !errors.Is(err, ErrJITDurationInvalid) {
		t.Fatalf("duration err = %v, want ErrJITDurationInvalid", err)
	}
	_, err = d.CreateDirectJITGrant(uid, Permission{Name: "NotARealPerm"}, 30, "INC-1000 unknown permission", "admin@jit.test")
	if !errors.Is(err, ErrInvalidJITSettings) {
		t.Fatalf("unknown perm err = %v, want ErrInvalidJITSettings", err)
	}
}

// TestJITEligibilitySelfActivateAndApproval verifies ineligible users are
// denied, eligible users can self-activate when no approval is required,
// pending requests block self-approval by user ID, username, or requester,
// and another approver activates the grant.
func TestJITEligibilitySelfActivateAndApproval(t *testing.T) {
	d, errDB := freshDirectory(t)
	if errDB == nil {
		t.Fatal("nil db")
	}
	_, err := d.CreateDomain("jit.test", "/tmp/jit")
	mustNoErr(t, "create domain", err)
	aliceID := seedJITUser(t, d, "alice@jit.test")
	bobID := seedJITUser(t, d, "bob@jit.test")

	_, err = d.RequestJITGrant(aliceID, Permission{Name: PermSystemAdmin}, 30, "INC-2001 ineligible test", "alice@jit.test")
	if !errors.Is(err, ErrJITNotEligible) {
		t.Fatalf("ineligible err = %v, want ErrJITNotEligible", err)
	}

	eligSelf, err := d.CreateJITEligibility(JITEligibility{
		UserID: aliceID, Permission: PermDiscoveryManagement, MaxDurationMin: 60, RequireApproval: false, CreatedBy: "admin@jit.test",
	})
	mustNoErr(t, "create self eligibility", err)
	hasElig, err := d.HasJITEligibility(aliceID)
	mustNoErr(t, "has eligibility", err)
	wantEq(t, "has eligibility", hasElig, true)
	act, err := d.RequestJITGrant(aliceID, Permission{Name: PermDiscoveryManagement}, 30, "INC-2002 self activate", "alice@jit.test")
	mustNoErr(t, "self activate", err)
	wantEq(t, "self activated status", act.Status, JITStatusActive)
	mustNoErr(t, "delete self eligibility", deleteEligOK(d, eligSelf.ID))

	eligApp, err := d.CreateJITEligibility(JITEligibility{
		UserID: aliceID, Permission: PermSystemAdmin, MaxDurationMin: 120, RequireApproval: true, CreatedBy: "admin@jit.test",
	})
	mustNoErr(t, "create approval eligibility", err)
	wantEq(t, "approval eligibility created", eligApp.ID > 0, true)

	pend, err := d.RequestJITGrant(aliceID, Permission{Name: PermSystemAdmin}, 60, "INC-2003 emergency repair", "alice@jit.test")
	mustNoErr(t, "request pending", err)
	wantEq(t, "pending status", pend.Status, JITStatusPending)

	assertSelfApprovalDenied(t, d, pend.ID, aliceID)

	approved, err := d.ApproveJITGrant(pend.ID, "bob@jit.test", bobID, "verified ticket")
	mustNoErr(t, "bob approves", err)
	wantEq(t, "approved status", approved.Status, JITStatusActive)
	perms, err := d.EffectivePermissions(aliceID)
	mustNoErr(t, "effective perms after approve", err)
	wantEq(t, "alice has SystemAdmin", hasPerm(perms, PermSystemAdmin, ""), true)
}

func deleteEligOK(d *SQLDirectory, id int64) error {
	ok, err := d.DeleteJITEligibility(id)
	if err != nil {
		return err
	}
	if !ok {
		return sql.ErrNoRows
	}
	return nil
}

func assertSelfApprovalDenied(t *testing.T, d *SQLDirectory, grantID, aliceID int64) {
	t.Helper()
	_, err := d.ApproveJITGrant(grantID, "other@jit.test", aliceID, "by id")
	if !errors.Is(err, ErrJITSelfApprovalForbidden) {
		t.Fatalf("self-approve by id err = %v, want ErrJITSelfApprovalForbidden", err)
	}
	_, err = d.ApproveJITGrant(grantID, "ALICE@JIT.TEST", 9999, "by email")
	if !errors.Is(err, ErrJITSelfApprovalForbidden) {
		t.Fatalf("self-approve by email err = %v, want ErrJITSelfApprovalForbidden", err)
	}
	_, err = d.ApproveJITGrant(grantID, "alice@jit.test", 0, "by requester")
	if !errors.Is(err, ErrJITSelfApprovalForbidden) {
		t.Fatalf("self-approve by requester err = %v, want ErrJITSelfApprovalForbidden", err)
	}
}

// TestJITDenyRevokeAndPolicyReCheck verifies denial, immediate revocation,
// invalid transitions, and that disabling JIT blocks approving pending grants.
func TestJITDenyRevokeAndPolicyReCheck(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("nil db")
	}
	_, err := d.CreateDomain("jit.test", "/tmp/jit")
	mustNoErr(t, "create domain", err)
	aliceID := seedJITUser(t, d, "alice@jit.test")
	bobID := seedJITUser(t, d, "bob@jit.test")
	_, err = d.CreateJITEligibility(JITEligibility{
		UserID: aliceID, Permission: PermComplianceAdmin, MaxDurationMin: 120, RequireApproval: true, CreatedBy: "bob@jit.test",
	})
	mustNoErr(t, "create eligibility", err)

	g1, err := d.RequestJITGrant(aliceID, Permission{Name: PermComplianceAdmin}, 30, "INC-3001 deny me", "alice@jit.test")
	mustNoErr(t, "request g1", err)
	denied, err := d.DenyJITGrant(g1.ID, "bob@jit.test", "insufficient detail")
	mustNoErr(t, "deny g1", err)
	wantEq(t, "denied status", denied.Status, JITStatusDenied)
	_, err = d.ApproveJITGrant(g1.ID, "bob@jit.test", bobID, "late")
	if !errors.Is(err, ErrJITInvalidTransition) {
		t.Fatalf("approve denied err = %v, want ErrJITInvalidTransition", err)
	}

	g2, err := d.RequestJITGrant(aliceID, Permission{Name: PermComplianceAdmin}, 30, "INC-3002 disable before approve", "alice@jit.test")
	mustNoErr(t, "request g2", err)
	t.Cleanup(func() {
		if rErr := d.SetJITAccessSettings(DefaultJITAccessSettings()); rErr != nil {
			t.Errorf("restore jit settings: %v", rErr)
		}
	})
	cfg := DefaultJITAccessSettings()
	cfg.Enabled = false
	mustNoErr(t, "disable jit", d.SetJITAccessSettings(cfg))
	_, err = d.ApproveJITGrant(g2.ID, "bob@jit.test", bobID, "blocked")
	if !errors.Is(err, ErrJITDisabled) {
		t.Fatalf("approve while disabled err = %v, want ErrJITDisabled", err)
	}

	rev, err := d.RevokeJITGrant(g2.ID, "bob@jit.test", "policy disabled")
	mustNoErr(t, "revoke pending g2", err)
	wantEq(t, "revoked status", rev.Status, JITStatusRevoked)
	_, err = d.RevokeJITGrant(g2.ID, "bob@jit.test", "again")
	if !errors.Is(err, ErrJITInvalidTransition) {
		t.Fatalf("double revoke err = %v, want ErrJITInvalidTransition", err)
	}
}
