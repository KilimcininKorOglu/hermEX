package directory

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMRMTagsAndPoliciesCRUD(t *testing.T) {
	d := freshSQL(t)

	// Hostile / invalid inputs must be rejected.
	for _, bad := range []RetentionTag{
		{Name: "", TagType: RetentionTagInbox, Action: RetentionActionMoveToArchive, RetentionDays: 30},
		{Name: "bad\r\ncrlf", TagType: RetentionTagInbox, Action: RetentionActionMoveToArchive, RetentionDays: 30},
		{Name: "bad-type", TagType: "InvalidFolder", Action: RetentionActionMoveToArchive, RetentionDays: 30},
		{Name: "bad-action", TagType: RetentionTagInbox, Action: "DropTable", RetentionDays: 30},
		{Name: "missing-cat", TagType: RetentionTagCategory, Action: RetentionActionMoveToArchive, RetentionDays: 30},
		{Name: "neg-days", TagType: RetentionTagInbox, Action: RetentionActionMoveToArchive, RetentionDays: -1},
	} {
		if _, err := d.CreateRetentionTag(bad); err == nil {
			t.Fatalf("expected CreateRetentionTag error for %+v", bad)
		}
	}

	catID, err := d.CreateRetentionTag(RetentionTag{
		Name: "Finance 90d Archive", TagType: RetentionTagCategory,
		CategoryName: "Finance", RetentionDays: 90, Action: RetentionActionMoveToArchive, IsVisible: true,
	})
	mustNoErr(t, "create category tag", err)
	dpt1, err := d.CreateRetentionTag(RetentionTag{
		Name: "DPT Archive 365d", TagType: RetentionTagAll,
		RetentionDays: 365, Action: RetentionActionMoveToArchive, IsVisible: true,
	})
	mustNoErr(t, "create archive DPT", err)
	dpt2, err := d.CreateRetentionTag(RetentionTag{
		Name: "DPT Archive 180d", TagType: RetentionTagAll,
		RetentionDays: 180, Action: RetentionActionMoveToArchive, IsVisible: true,
	})
	mustNoErr(t, "create second archive DPT", err)

	// Two archive DPTs in one policy must be rejected.
	if _, err := d.CreateRetentionPolicy(RetentionPolicy{Name: "DupArchDPT", TagIDs: []int64{dpt1, dpt2}}); err == nil {
		t.Fatal("expected duplicate archive DPT error")
	}

	polID, err := d.CreateRetentionPolicy(RetentionPolicy{
		Name: "Corp MRM", Description: "Archive policy", TagIDs: []int64{catID, dpt1},
	})
	mustNoErr(t, "create policy", err)
	pol, ok, err := d.GetRetentionPolicy(polID)
	mustNoErr(t, "get policy", err)
	wantEq(t, "policy found", ok, true)
	wantEq(t, "policy tag count", len(pol.Tags), 2)

	found, err := d.UpdateRetentionTag(RetentionTag{
		ID: catID, Name: "Finance 120d Archive", TagType: RetentionTagCategory,
		CategoryName: "Finance", RetentionDays: 120, Action: RetentionActionMoveToArchive, IsVisible: true,
	})
	mustNoErr(t, "update tag", err)
	wantEq(t, "update tag found", found, true)

	removed, err := d.DeleteRetentionPolicy(polID)
	mustNoErr(t, "delete policy", err)
	wantEq(t, "delete policy removed", removed, true)
}

func TestMRMEffectivePolicyAndHold(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	domID := mustCreateDomain(t, d, root, "mrm.test")
	seedUser(t, d, root, "alice@mrm.test", "secret-pw1")

	tagID, err := d.CreateRetentionTag(RetentionTag{
		Name: "Inbox 30d", TagType: RetentionTagInbox, RetentionDays: 30, Action: RetentionActionMoveToDeletedItems, IsVisible: true,
	})
	mustNoErr(t, "create tag", err)
	domPolID, err := d.CreateRetentionPolicy(RetentionPolicy{Name: "DomPol", TagIDs: []int64{tagID}})
	mustNoErr(t, "create domain policy", err)
	userPolID, err := d.CreateRetentionPolicy(RetentionPolicy{Name: "UserPol", TagIDs: []int64{tagID}})
	mustNoErr(t, "create user policy", err)

	ok, err := d.SetDomainDefaultRetentionPolicy(domID, &domPolID)
	mustNoErr(t, "set domain policy", err)
	wantEq(t, "domain found", ok, true)

	eff, found, err := d.GetEffectiveUserRetention("alice@mrm.test")
	mustNoErr(t, "effective retention domain", err)
	wantEq(t, "user exists", found, true)
	wantEq(t, "effective source domain", eff.Source, "domain")
	wantEq(t, "effective domain policy id", eff.Policy.ID, domPolID)

	ok, err = d.SetUserRetention("alice@mrm.test", &userPolID, true, "legal hold")
	mustNoErr(t, "set user policy override", err)
	wantEq(t, "user found", ok, true)

	eff, found, err = d.GetEffectiveUserRetention("alice@mrm.test")
	mustNoErr(t, "effective retention user", err)
	wantEq(t, "user exists 2", found, true)
	wantEq(t, "effective source user", eff.Source, "user")
	wantEq(t, "effective user policy id", eff.Policy.ID, userPolID)
	wantEq(t, "retention hold flag", eff.Hold, true)

	targets, err := d.ListMRMTargetMailboxesForHomeserver(0)
	mustNoErr(t, "list targets", err)
	wantEq(t, "mrm target count", len(targets), 1)
	wantEq(t, "target retention hold", targets[0].RetentionHold, true)
}

func TestArchiveLifecycleAndLitigationHoldProtection(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	seedDomain(t, d, root, "arch.test")
	seedUser(t, d, root, "alice@arch.test", "secret-pw1")

	archDir := filepath.Join(root, "archive", "arch.test", "alice")
	quota := int64(10240)
	st, err := d.EnableUserArchive("alice@arch.test", archDir, "Alice Archive", &quota)
	mustNoErr(t, "enable archive", err)
	wantEq(t, "archive enabled", st.Enabled, true)
	wantEq(t, "archive provisioned", st.Provisioned, true)
	wantEq(t, "archive quota", st.QuotaKB, int64(10240))

	byGUID, found, err := d.ResolveArchiveByGUID(st.GUID)
	mustNoErr(t, "resolve archive by guid", err)
	wantEq(t, "guid found", found, true)
	wantEq(t, "guid owner", byGUID.Username, "alice@arch.test")

	// Soft-disable keeps data on disk and AllMaildirs + HeldMaildirs still include archive store.
	ok, err := d.DisableUserArchive("alice@arch.test")
	mustNoErr(t, "disable archive", err)
	wantEq(t, "disable found", ok, true)
	if _, statErr := os.Stat(archDir); statErr != nil {
		t.Fatalf("soft-disable must keep archive maildir on disk: %v", statErr)
	}

	holdID, err := d.CreateLitigationHold(LitigationHold{
		TargetType: HoldTargetUser, TargetLabel: "alice@arch.test", Enabled: true, Reason: "case-1",
	})
	mustNoErr(t, "create litigation hold", err)
	held, err := d.HeldMaildirs(time.Now())
	mustNoErr(t, "held maildirs", err)
	wantEq(t, "archive maildir covered by hold", held[archDir], true)

	// Purge must be blocked under active Litigation Hold.
	if _, err := d.PurgeUserArchive("alice@arch.test"); !errors.Is(err, ErrLitigationHoldActive) {
		t.Fatalf("expected ErrLitigationHoldActive on purge under hold, got %v", err)
	}

	_, err = d.DeleteLitigationHold(holdID)
	mustNoErr(t, "remove hold", err)
	purged, err := d.PurgeUserArchive("alice@arch.test")
	mustNoErr(t, "purge archive", err)
	wantEq(t, "archive purged", purged, true)
	if _, statErr := os.Stat(archDir); !os.IsNotExist(statErr) {
		t.Fatalf("purged archive dir still exists: %v", statErr)
	}
}
