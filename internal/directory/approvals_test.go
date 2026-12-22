package directory

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

func openApprovalTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	resetApprovalSettings(t, d)
	t.Cleanup(func() {
		cleanTables(t, db)
		resetApprovalSettings(t, d)
	})
	return d
}

func resetApprovalSettings(t *testing.T, d *SQLDirectory) {
	t.Helper()
	err := d.SetApprovalSettings(DefaultApprovalSettings())
	mustNoErr(t, "reset approval settings", err)
}

func TestApprovalSettingsAndValidation(t *testing.T) {
	// Source: user spec requiring disabled-by-default DB settings, 24h TTL, and action toggles.
	d := openApprovalTestDir(t)
	assertApprovalSettingsDefaultsAndBounds(t, d)
	want := ApprovalSettings{
		Enabled:         true,
		TTLHours:        12,
		MinReasonLen:    5,
		RequiredActions: []string{ApprovalActionDomainDelete, ApprovalActionEDiscoveryExport},
	}
	mustNoErr(t, "SetApprovalSettings", d.SetApprovalSettings(want))
	after, found, err := d.GetApprovalSettings()
	if err != nil || !found || !after.Enabled || after.TTLHours != 12 || after.MinReasonLen != 5 {
		t.Fatalf("persisted mismatch: found=%v err=%v got=%+v", found, err, after)
	}
	if !after.RequiresApproval(ApprovalActionEDiscoveryItemExport) || after.RequiresApproval(ApprovalActionArchivePurge) {
		t.Fatalf("RequiresApproval mapping mismatch: %+v", after)
	}
}

func assertApprovalSettingsDefaultsAndBounds(t *testing.T, d *SQLDirectory) {
	t.Helper()
	got, _, err := d.GetApprovalSettings()
	mustNoErr(t, "GetApprovalSettings", err)
	if got.Enabled || got.TTLHours != DefApprovalTTLHours || len(got.RequiredActions) != len(DefaultApprovalActions) {
		t.Fatalf("unexpected defaults: %+v", got)
	}
	if err := d.SetApprovalSettings(ApprovalSettings{Enabled: true, RequiredActions: []string{"bogus"}}); !errors.Is(err, ErrInvalidApprovalSettings) {
		t.Fatalf("expected ErrInvalidApprovalSettings for unknown action, got %v", err)
	}
	if err := d.SetApprovalSettings(ApprovalSettings{Enabled: true, TTLHours: MaxApprovalTTLHours + 1}); !errors.Is(err, ErrInvalidApprovalSettings) {
		t.Fatalf("expected ErrInvalidApprovalSettings for TTL above max, got %v", err)
	}
}

func TestApprovalLifecycleAndSelfDecisionBan(t *testing.T) {
	// Source: dual-control separation of duties forbids self-approval, double-claim, and expired execution.
	d := openApprovalTestDir(t)
	domID, err := d.CreateDomain("approvals.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	if domID <= 0 {
		t.Fatal("domain id must be positive")
	}
	u1, err := d.CreateUser("admin1@approvals.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create admin1", err)
	u2, err := d.CreateUser("admin2@approvals.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create admin2", err)
	target, err := d.CreateUser("alice@approvals.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create alice", err)
	mustNoErr(t, "enable approvals", d.SetApprovalSettings(ApprovalSettings{Enabled: true, TTLHours: 2, MinReasonLen: 4, RequiredActions: DefaultApprovalActions}))
	if _, err := d.CreateApprovalRequest(ApprovalRequest{
		Action: ApprovalActionSystemAdminGrant, TargetType: "user", TargetLabel: "alice@approvals.test",
		PayloadJSON: `{"kind":"admin_role"}`, Reason: "no", RequestedByUserID: u1, RequestedByLogin: "admin1@approvals.test",
	}); !errors.Is(err, ErrApprovalReasonTooShort) {
		t.Fatalf("expected ErrApprovalReasonTooShort, got %v", err)
	}
	assertClaimExecuteSysAdmin(t, d, u1, u2, target)
}

func assertClaimExecuteSysAdmin(t *testing.T, d *SQLDirectory, u1, u2, target int64) {
	t.Helper()
	req, err := d.CreateApprovalRequest(ApprovalRequest{
		Action: ApprovalActionSystemAdminGrant, TargetType: "user", TargetLabel: "alice@approvals.test",
		PayloadJSON:       `{"kind":"admin_role","user_id":` + strconv.FormatInt(target, 10) + `,"role":"system","scope_id":0}`,
		Reason:            "Need second sysadmin",
		RequestedByUserID: u1,
		RequestedByLogin:  "admin1@approvals.test",
	})
	if err != nil || req.Status != ApprovalStatusPending {
		t.Fatalf("CreateApprovalRequest: err=%v req=%+v", err, req)
	}
	if _, err := d.ClaimApprovalForExecution(req.ID, u1, "admin1@approvals.test", "self", time.Now()); !errors.Is(err, ErrApprovalSelfDecisionForbidden) {
		t.Fatalf("expected self-approval rejection, got %v", err)
	}
	claimed, err := d.ClaimApprovalForExecution(req.ID, u2, "admin2@approvals.test", "approved", time.Now())
	if err != nil || claimed.Status != ApprovalStatusExecuting {
		t.Fatalf("ClaimApprovalForExecution: err=%v got=%+v", err, claimed)
	}
	assertFinishSysAdminApproval(t, d, claimed, u2, target)
}

func assertFinishSysAdminApproval(t *testing.T, d *SQLDirectory, claimed ApprovalRequest, u2, target int64) {
	t.Helper()
	if _, err := d.ClaimApprovalForExecution(claimed.ID, u2, "admin2@approvals.test", "dup", time.Now()); !errors.Is(err, ErrApprovalInvalidTransition) {
		t.Fatalf("expected ErrApprovalInvalidTransition on duplicate claim, got %v", err)
	}
	resJSON, execErr := d.ExecuteApprovalPayload(claimed)
	mustNoErr(t, "ExecuteApprovalPayload", execErr)
	done, err := d.CompleteApprovalExecution(claimed.ID, resJSON, nil)
	if err != nil || done.Status != ApprovalStatusExecuted {
		t.Fatalf("CompleteApprovalExecution: err=%v done=%+v", err, done)
	}
	roles, err := d.AdminRoles(target)
	if err != nil || len(roles) != 1 || roles[0].Role != AdminSystem {
		t.Fatalf("expected SystemAdmin granted after execution, got roles=%+v err=%v", roles, err)
	}
}

func TestApprovalDenyCancelAndExpiry(t *testing.T) {
	// Source: dual-control queue state machine requires deny, cancel, and automatic TTL expiry.
	d := openApprovalTestDir(t)
	domID, err := d.CreateDomain("apstate.test", t.TempDir())
	mustNoErr(t, "create domain", err)
	if domID <= 0 {
		t.Fatal("domain id must be positive")
	}
	u1, err := d.CreateUser("a1@apstate.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create a1", err)
	u2, err := d.CreateUser("a2@apstate.test", "StrongPass!123", t.TempDir())
	mustNoErr(t, "create a2", err)
	r1, err := d.CreateApprovalRequest(ApprovalRequest{
		Action: ApprovalActionDomainDelete, TargetType: "domain", TargetLabel: "apstate.test",
		PayloadJSON: `{"domain_id":1,"delete_files":false}`, RequestedByUserID: u1, RequestedByLogin: "a1@apstate.test",
	})
	mustNoErr(t, "create r1", err)
	if _, err := d.DenyApprovalRequest(r1.ID, u1, "a1@apstate.test", "self", time.Now()); !errors.Is(err, ErrApprovalSelfDecisionForbidden) {
		t.Fatalf("expected self-deny rejection, got %v", err)
	}
	denied, err := d.DenyApprovalRequest(r1.ID, u2, "a2@apstate.test", "no", time.Now())
	if err != nil || denied.Status != ApprovalStatusDenied {
		t.Fatalf("DenyApprovalRequest: err=%v got=%+v", err, denied)
	}
	assertApprovalCancelAndExpiry(t, d, u1, u2)
}

func assertApprovalCancelAndExpiry(t *testing.T, d *SQLDirectory, u1, u2 int64) {
	t.Helper()
	r2, err := d.CreateApprovalRequest(ApprovalRequest{
		Action: ApprovalActionArchivePurge, TargetType: "user", TargetLabel: "a1@apstate.test",
		PayloadJSON: `{"email":"a1@apstate.test"}`, RequestedByUserID: u1, RequestedByLogin: "a1@apstate.test",
	})
	mustNoErr(t, "create r2", err)
	cancelled, err := d.CancelApprovalRequest(r2.ID, u1, "a1@apstate.test", false, "changed mind", time.Now())
	if err != nil || cancelled.Status != ApprovalStatusCancelled {
		t.Fatalf("CancelApprovalRequest: err=%v got=%+v", err, cancelled)
	}
	r3, err := d.CreateApprovalRequest(ApprovalRequest{
		Action: ApprovalActionArchivePurge, TargetType: "user", TargetLabel: "a2@apstate.test",
		PayloadJSON: `{"email":"a2@apstate.test"}`, RequestedByUserID: u1, RequestedByLogin: "a1@apstate.test",
	})
	mustNoErr(t, "create r3", err)
	if _, err := d.ClaimApprovalForExecution(r3.ID, u2, "a2@apstate.test", "late", time.Unix(r3.ExpiresAt+1, 0)); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired, got %v", err)
	}
	items, err := d.ListApprovalRequests(ApprovalFilter{Status: ApprovalStatusExpired})
	if err != nil || len(items) != 1 || items[0].ID != r3.ID {
		t.Fatalf("expected expired request listed, got %+v err=%v", items, err)
	}
}
