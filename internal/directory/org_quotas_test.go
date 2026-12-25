package directory

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func seedQuotaOrg(t *testing.T, d *SQLDirectory, root, orgName, domainName string) (orgID, domID int64) {
	t.Helper()
	var err error
	orgID, err = d.CreateOrg(orgName, "tenant quota test")
	mustNoErr(t, "create org", err)
	domID = mustCreateDomain(t, d, root, domainName)
	ok, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "attach domain", err)
	wantEq(t, "attach found", ok, true)
	return orgID, domID
}

func TestOrgQuotaSeatAndListEnforcement(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, domID := seedQuotaOrg(t, d, root, "QuotaOrg", "quota.test")

	ok, err := d.SetOrgQuotas(orgID, OrgQuotas{
		MaxUsers: 1, MaxDomains: 1, MaxSharedMailboxes: 1, MaxMLists: 1,
	})
	mustNoErr(t, "set quotas", err)
	wantEq(t, "set quotas found", ok, true)

	// Negative limit is rejected and keeps stored values.
	_, err = d.SetOrgQuotas(orgID, OrgQuotas{MaxUsers: -1})
	wantErr(t, "negative quota refused", err)

	seedUser(t, d, root, "u1@quota.test", "StrongPass!123")
	_, err = d.CreateUser("u2@quota.test", "StrongPass!123", filepath.Join(root, "u2"))
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("second user err = %v, want ErrOrgQuotaExceeded", err)
	}

	// Rooms and equipment do not consume max_users seats.
	_, err = d.CreateRoom("room1@quota.test", "Room 1", filepath.Join(root, "room1"), 8, false)
	mustNoErr(t, "room ignores max_users", err)

	// Converting u1 to shared frees the user seat and consumes the shared seat.
	u1, found, err := d.GetUser("u1@quota.test")
	mustNoErr(t, "get u1", err)
	wantEq(t, "u1 found", found, true)
	ok, err = d.UpdateUser("u1@quota.test", UserUpdate{
		Status: UserStatusShared, DisplayType: u1.DisplayType, Homeserver: u1.Homeserver,
	})
	mustNoErr(t, "convert u1 to shared", err)
	wantEq(t, "u1 updated", ok, true)

	seedUser(t, d, root, "u2@quota.test", "StrongPass!123")
	_, err = d.UpdateUser("u2@quota.test", UserUpdate{
		Status: UserStatusShared, DisplayType: u1.DisplayType, Homeserver: u1.Homeserver,
	})
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("second shared mailbox err = %v, want ErrOrgQuotaExceeded", err)
	}

	// Reverting u1 back to active fails because u2 holds the sole user seat.
	_, err = d.UpdateUser("u1@quota.test", UserUpdate{
		Status: UserStatusActive, DisplayType: u1.DisplayType, Homeserver: u1.Homeserver,
	})
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("revert shared to active err = %v, want ErrOrgQuotaExceeded", err)
	}

	// Distribution lists enforce max_mlists.
	_, err = d.CreateMList("l1@quota.test", MListTypeNormal, 0)
	mustNoErr(t, "first mlist", err)
	_, err = d.CreateMList("l2@quota.test", MListTypeNormal, 0)
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("second mlist err = %v, want ErrOrgQuotaExceeded", err)
	}

	// Idempotent re-attach succeeds; attaching a second domain fails max_domains.
	ok, err = d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "idempotent re-attach", err)
	wantEq(t, "re-attach ok", ok, true)

	dom2 := mustCreateDomain(t, d, root, "quota2.test")
	_, err = d.AssignDomainToOrg(dom2, orgID)
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("second domain attach err = %v, want ErrOrgQuotaExceeded", err)
	}
}

func TestOrgQuotaStorageAndDailySendEnforcement(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, domID := seedQuotaOrg(t, d, root, "StoreOrg", "store.test")
	seedUser(t, d, root, "a@store.test", "StrongPass!123")
	u, _, err := d.GetUser("a@store.test")
	mustNoErr(t, "get user", err)

	_, err = d.SetOrgQuotas(orgID, OrgQuotas{MaxStorageMB: 10, MaxDailySends: 2})
	mustNoErr(t, "set quotas", err)

	// Allocated quota cap (10 MiB = 10240 KiB).
	mustNoErr(t, "allocate 8 MiB", d.SetUserAllocatedQuotaKB("a@store.test", 8*1024))
	if err := d.CheckOrgStorageQuotaForNewUser("b@store.test", 3*1024); !errors.Is(err, ErrOrgStorageExceeded) {
		t.Fatalf("new user 3 MiB err = %v, want ErrOrgStorageExceeded", err)
	}
	if err := d.SetUserAllocatedQuotaKB("a@store.test", 11*1024); !errors.Is(err, ErrOrgStorageExceeded) {
		t.Fatalf("raise to 11 MiB err = %v, want ErrOrgStorageExceeded", err)
	}

	// Lowering cap below current allocation is allowed and decreasing stays allowed.
	_, err = d.SetOrgQuotas(orgID, OrgQuotas{MaxStorageMB: 4, MaxDailySends: 2})
	mustNoErr(t, "lower storage cap", err)
	mustNoErr(t, "decrease below lowered cap", d.SetUserAllocatedQuotaKB("a@store.test", 6*1024))

	// Snapshot disk usage check blocks when latest snapshot meets or exceeds cap.
	day := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	mustNoErr(t, "record snapshot", d.UpsertStorageUsageSnapshot(StorageUsageSnapshot{
		SnapshotDate: day.Format("2006-01-02"), UserID: u.ID, UserEmail: u.Username,
		DomainID: domID, OrgID: orgID, AccountKind: "user", UsedBytes: 5 * 1024 * 1024, CreatedAt: day.Unix(),
	}))
	over, err := d.IsOrgOverStorageLimit("a@store.test")
	mustNoErr(t, "check snapshot", err)
	wantEq(t, "over storage snapshot", over, true)

	// Daily send UTC counter enforces cap, supports refund, and resets next UTC day.
	mustNoErr(t, "send 2 external", d.TryConsumeOrgDailySend("a@store.test", 2, day))
	if err := d.TryConsumeOrgDailySend("a@store.test", 1, day); !errors.Is(err, ErrOrgDailySendLimit) {
		t.Fatalf("3rd external send err = %v, want ErrOrgDailySendLimit", err)
	}
	mustNoErr(t, "refund 1", d.RefundOrgDailySend("a@store.test", 1, day))
	mustNoErr(t, "retry 1 after refund", d.TryConsumeOrgDailySend("a@store.test", 1, day))
	nextDay := day.Add(24 * time.Hour)
	mustNoErr(t, "next UTC day resets", d.TryConsumeOrgDailySend("a@store.test", 2, nextDay))

	st, found, err := d.GetOrgQuotaStatus(orgID, nextDay)
	mustNoErr(t, "quota status", err)
	wantEq(t, "status found", found, true)
	wantEq(t, "daily sends next day", st.Usage.DailySendsUTC, int64(2))

	deleted, err := d.DeleteOrg(orgID)
	mustNoErr(t, "delete org", err)
	wantEq(t, "org deleted", deleted, true)
	wantRows(t, d.db, "org_daily_sends cascaded", 0, `SELECT COUNT(*) FROM org_daily_sends WHERE org_id = ?`, orgID)
}

func TestOrgQuotaDomainAttachChecksExistingTotals(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("AttachOrg", "attach")
	mustNoErr(t, "create org", err)
	_, err = d.SetOrgQuotas(orgID, OrgQuotas{MaxUsers: 1})
	mustNoErr(t, "set cap", err)

	domID := mustCreateDomain(t, d, root, "crowd.test")
	seedUser(t, d, root, "u1@crowd.test", "StrongPass!123")
	seedUser(t, d, root, "u2@crowd.test", "StrongPass!123")

	_, err = d.AssignDomainToOrg(domID, orgID)
	if !errors.Is(err, ErrOrgQuotaExceeded) {
		t.Fatalf("attaching crowded domain err = %v, want ErrOrgQuotaExceeded", err)
	}
}
