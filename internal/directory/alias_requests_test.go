package directory

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func seedAliasRequestFixtures(t *testing.T, d *SQLDirectory) (domA, domB, aliceID, bobID int64) {
	t.Helper()
	root := t.TempDir()
	domA = mustCreateDomain(t, d, root, "alpha.test")
	domB = mustCreateDomain(t, d, root, "beta.test")
	var err error
	aliceID, err = d.CreateUser("alice@alpha.test", "StrongPass!1", filepath.Join(root, "alice"))
	mustNoErr(t, "create alice", err)
	bobID, err = d.CreateUser("bob@beta.test", "StrongPass!1", filepath.Join(root, "bob"))
	mustNoErr(t, "create bob", err)
	return domA, domB, aliceID, bobID
}

func assertAliasRequestSettingsDefaults(t *testing.T, d *SQLDirectory) {
	t.Helper()
	def, found, err := d.GetAliasRequestSettings()
	mustNoErr(t, "get default alias req settings", err)
	wantEq(t, "default row absent after cleanTables", found, false)
	wantEq(t, "default enabled false", def.Enabled, false)
	wantEq(t, "default allow temporary", def.AllowTemporary, true)

	_, err = d.SubmitAliasRequest("alice@alpha.test", "sales@alpha.test", "Need alias", 0)
	if !errors.Is(err, ErrAliasRequestsDisabled) {
		t.Fatalf("disabled SubmitAliasRequest err = %v, want ErrAliasRequestsDisabled", err)
	}
	bad := def
	bad.MaxPendingPerUser = 0
	if !errors.Is(d.SetAliasRequestSettings(bad), ErrInvalidAliasRequestSettings) {
		t.Fatal("expected ErrInvalidAliasRequestSettings for max_pending_per_user=0")
	}
	bad = def
	bad.MaxTemporaryDays = 9999
	if !errors.Is(d.SetAliasRequestSettings(bad), ErrInvalidAliasRequestSettings) {
		t.Fatal("expected ErrInvalidAliasRequestSettings for max_temporary_days=9999")
	}
	mustNoErr(t, "enable alias requests", d.SetAliasRequestSettings(AliasRequestSettings{
		Enabled: true, AllowTemporary: true, MaxPendingPerUser: 2, MaxTemporaryDays: 30, RequestTTLHours: 48,
	}))
}

func assertAliasRequestValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if _, err := d.SubmitAliasRequest("alice@alpha.test", "evil@beta.test", "cross domain", 0); !errors.Is(err, ErrAliasNotLocal) {
		t.Fatalf("cross-domain err = %v, want ErrAliasNotLocal", err)
	}
	if _, err := d.SubmitAliasRequest("alice@alpha.test", "bad..local@alpha.test", "bad", 0); !errors.Is(err, ErrInvalidAliasRequest) {
		t.Fatalf("bad local err = %v, want ErrInvalidAliasRequest", err)
	}
	if _, err := d.SubmitAliasRequest("alice@alpha.test", "temp@alpha.test", "too long", 90); !errors.Is(err, ErrInvalidAliasRequest) {
		t.Fatalf("excess duration err = %v, want ErrInvalidAliasRequest", err)
	}
	if _, err := d.SubmitAliasRequest("alice@alpha.test", "bob@beta.test", "existing user", 0); !errors.Is(err, ErrAliasNotLocal) {
		t.Fatalf("existing user cross-domain err = %v, want ErrAliasNotLocal", err)
	}
	empty, err := d.ListAliasRequestsForUser("alice@alpha.test")
	mustNoErr(t, "list empty alias requests", err)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty ListAliasRequestsForUser = %#v, want non-nil empty slice", empty)
	}
}

func assertAliasApprovalAndExpiry(t *testing.T, d *SQLDirectory, domA, aliceID, bobID int64) {
	t.Helper()
	reqPerm, err := d.SubmitAliasRequest("alice@alpha.test", "sales@alpha.test", "Customer inquiries", 0)
	mustNoErr(t, "submit permanent alias request", err)
	wantEq(t, "scope domain id", reqPerm.ScopeDomainID, domA)
	wantEq(t, "action alias_create", reqPerm.Action, ApprovalActionAliasCreate)

	if _, dupErr := d.SubmitAliasRequest("alice@alpha.test", "sales@alpha.test", "dup", 0); !errors.Is(dupErr, ErrAliasRequestDuplicate) {
		t.Fatalf("duplicate pending err = %v, want ErrAliasRequestDuplicate", dupErr)
	}
	reqTemp, err := d.SubmitAliasRequest("alice@alpha.test", "promo@alpha.test", "Campaign", 7)
	mustNoErr(t, "submit temp alias request", err)
	if _, qErr := d.SubmitAliasRequest("alice@alpha.test", "third@alpha.test", "over quota", 0); !errors.Is(qErr, ErrAliasRequestQuotaExceeded) {
		t.Fatalf("quota err = %v, want ErrAliasRequestQuotaExceeded", qErr)
	}
	if _, selfErr := d.ClaimApprovalForExecution(reqPerm.ID, aliceID, "alice@alpha.test", "self", time.Now()); !errors.Is(selfErr, ErrApprovalSelfDecisionForbidden) {
		t.Fatalf("self-approval err = %v, want ErrApprovalSelfDecisionForbidden", selfErr)
	}
	if _, cancelErr := d.CancelUserAliasRequest(reqPerm.ID, "bob@beta.test", "hijack"); !errors.Is(cancelErr, ErrAliasRequestNotFound) {
		t.Fatalf("cross-user cancel err = %v, want ErrAliasRequestNotFound", cancelErr)
	}

	claimed, err := d.ClaimApprovalForExecution(reqPerm.ID, bobID, "admin@alpha.test", "ok", time.Now())
	mustNoErr(t, "claim perm", err)
	resJSON, execErr := d.ExecuteApprovalPayload(claimed)
	mustNoErr(t, "exec perm", execErr)
	_, err = d.CompleteApprovalExecution(reqPerm.ID, resJSON, execErr)
	mustNoErr(t, "complete perm", err)

	ids, err := d.Identities("alice@alpha.test")
	mustNoErr(t, "identities after perm approval", err)
	if !slices.Contains(ids, "sales@alpha.test") {
		t.Fatalf("sales@alpha.test missing from identities: %v", ids)
	}

	cancelled, err := d.CancelUserAliasRequest(reqTemp.ID, "alice@alpha.test", "no longer needed")
	mustNoErr(t, "cancel own pending", err)
	wantEq(t, "cancelled status", cancelled.Status, ApprovalStatusCancelled)
}

func assertExpiredAliasDroppedAndReclaimed(t *testing.T, d *SQLDirectory) {
	t.Helper()
	past := time.Now().Add(-10 * time.Minute).Unix()
	mustNoErr(t, "insert expired temp alias", d.CreateAliasWithExpiry("oldtemp@alpha.test", "alice@alpha.test", past))

	ids, err := d.Identities("alice@alpha.test")
	mustNoErr(t, "identities with expired alias", err)
	if slices.Contains(ids, "oldtemp@alpha.test") {
		t.Fatalf("expired alias leaked into Identities: %v", ids)
	}
	if _, ok := d.Resolve("oldtemp@alpha.test"); ok {
		t.Fatal("expired alias resolved, want false")
	}
	swept, err := d.SweepExpiredAliases(time.Now())
	mustNoErr(t, "sweep expired aliases", err)
	wantEq(t, "swept count", swept, int64(1))
	mustNoErr(t, "reuse swept address", d.CreateAliasWithExpiry("oldtemp@alpha.test", "alice@alpha.test", 0))
}

func TestAliasRequestsLifecycleAndExpiry(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)

	domA, _, aliceID, bobID := seedAliasRequestFixtures(t, d)
	assertAliasRequestSettingsDefaults(t, d)
	assertAliasRequestValidation(t, d)
	assertAliasApprovalAndExpiry(t, d, domA, aliceID, bobID)
	assertExpiredAliasDroppedAndReclaimed(t, d)
}
