package directory

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateLitigationHoldRejectsAdversarialInputs(t *testing.T) {
	valid := LitigationHold{
		TargetType:  HoldTargetUser,
		TargetLabel: "alice@hold.test",
		Enabled:     true,
		Reason:      "Matter #2026-01",
		CreatedBy:   "postmaster@hold.test",
	}
	if err := ValidateLitigationHold(valid); err != nil {
		t.Fatalf("valid hold failed: %v", err)
	}

	cases := []struct {
		name string
		edit func(h *LitigationHold)
	}{
		{"bad_target_type", func(h *LitigationHold) { h.TargetType = "tenant" }},
		{"negative_target_id", func(h *LitigationHold) { h.TargetID = -1 }},
		{"empty_target", func(h *LitigationHold) { h.TargetID = 0; h.TargetLabel = "  " }},
		{"crlf_reason", func(h *LitigationHold) { h.Reason = "Hold\r\nHeader" }},
		{"oversized_reason", func(h *LitigationHold) { h.Reason = strings.Repeat("r", maxHoldReasonLen+1) }},
		{"crlf_created_by", func(h *LitigationHold) { h.CreatedBy = "admin@x.test\n" }},
		{"negative_expiry", func(h *LitigationHold) { h.ExpiresAt = -10 }},
	}

	for i := range cases {
		h := valid
		cases[i].edit(&h)
		if err := ValidateLitigationHold(h); err == nil {
			t.Errorf("%s: expected validation error, got nil", cases[i].name)
		}
	}
}

func TestLitigationHoldResolutionExpiryAndScoping(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("HoldOrg", "")
	mustNoErr(t, "create org", err)
	dom1 := mustCreateDomain(t, d, root, "hold.test")
	dom2 := mustCreateDomain(t, d, root, "free.test")
	assigned, err := d.AssignDomainToOrg(dom1, orgID)
	mustNoErr(t, "assign dom1", err)
	wantEq(t, "assigned dom1", assigned, true)

	mustCreateUser(t, d, root, "alice@hold.test", "StrongPass!123")
	mustNoErr(t, "create alias", d.CreateAlias("a-alias@hold.test", "alice@hold.test"))
	mustCreateUser(t, d, root, "bob@free.test", "StrongPass!123")

	now := time.Unix(1_800_000_000, 0)
	// Resolve target via alias + future expiry.
	holdID, err := d.CreateLitigationHold(LitigationHold{
		TargetType:  HoldTargetUser,
		TargetLabel: "a-alias@hold.test",
		Enabled:     true,
		Reason:      "Audit",
		CreatedBy:   "postmaster@hold.test",
		ExpiresAt:   now.Add(24 * time.Hour).Unix(),
	})
	mustNoErr(t, "create user hold via alias", err)

	got, ok, err := d.GetLitigationHold(holdID)
	mustNoErr(t, "get hold", err)
	wantEq(t, "hold found", ok, true)
	wantEq(t, "canonical label", got.TargetLabel, "alice@hold.test")

	// Duplicate hold for same target must fail.
	if _, dupErr := d.CreateLitigationHold(LitigationHold{
		TargetType:  HoldTargetUser,
		TargetLabel: "alice@hold.test",
		Enabled:     true,
	}); dupErr == nil {
		t.Fatal("expected duplicate target error, got nil")
	}

	heldBeforeExpiry, err := d.IsMailboxUnderLitigationHold("alice@hold.test", now)
	mustNoErr(t, "held before expiry", err)
	wantEq(t, "heldBeforeExpiry", heldBeforeExpiry, true)

	heldAfterExpiry, err := d.IsMailboxUnderLitigationHold("alice@hold.test", now.Add(25*time.Hour))
	mustNoErr(t, "held after expiry", err)
	wantEq(t, "heldAfterExpiry", heldAfterExpiry, false)

	// Bob in free.test is not under hold.
	bobHeld, err := d.IsMailboxUnderLitigationHold("bob@free.test", now)
	mustNoErr(t, "bob held", err)
	wantEq(t, "bobHeld", bobHeld, false)

	// Org hold covers all domains in orgID (including users in dom1 after user hold disabled).
	got.Enabled = false
	updated, err := d.UpdateLitigationHold(got)
	mustNoErr(t, "disable user hold", err)
	wantEq(t, "updated user hold", updated, true)

	orgHoldID, err := d.CreateLitigationHold(LitigationHold{
		TargetType:  HoldTargetOrg,
		TargetLabel: "HoldOrg",
		Enabled:     true,
		Reason:      "Org Hold",
	})
	mustNoErr(t, "create org hold", err)

	aliceByOrg, err := d.IsMailboxUnderLitigationHold("alice@hold.test", now)
	mustNoErr(t, "alice held by org", err)
	wantEq(t, "aliceByOrg", aliceByOrg, true)

	scopedFree, err := d.ListLitigationHoldsForScopes(false, nil, []int64{dom2})
	mustNoErr(t, "list free domain holds", err)
	wantEq(t, "free domain holds len", len(scopedFree), 0)

	scopedHold, err := d.ListLitigationHoldsForScopes(false, []int64{orgID}, []int64{dom1})
	mustNoErr(t, "list org+dom1 holds", err)
	wantEq(t, "scopedHold len", len(scopedHold), 2)

	deleted, err := d.DeleteLitigationHold(orgHoldID)
	mustNoErr(t, "delete org hold", err)
	wantEq(t, "deleted org hold", deleted, true)
}

func TestLitigationHoldBlocksDeletesAndDumpsterSweep(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	orgID, err := d.CreateOrg("ProtectedOrg", "")
	mustNoErr(t, "create org", err)
	domID := mustCreateDomain(t, d, root, "shield.test")
	assigned, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "assign dom", err)
	wantEq(t, "assigned dom", assigned, true)

	mustCreateUser(t, d, root, "alice@shield.test", "StrongPass!123")
	mustCreateUser(t, d, root, "bob@shield.test", "StrongPass!123")

	aliceInfo, found, err := d.GetUser("alice@shield.test")
	mustNoErr(t, "alice info", err)
	wantEq(t, "alice found", found, true)
	bobInfo, found, err := d.GetUser("bob@shield.test")
	mustNoErr(t, "bob info", err)
	wantEq(t, "bob found", found, true)

	// Seed aged + fresh soft-deleted items in both mailboxes; default/14d window
	// would purge the 40d item in each mailbox unless Litigation Hold protects it.
	seedAgedDumpster(t, aliceInfo.Maildir)
	seedAgedDumpster(t, bobInfo.Maildir)

	mustNoErr(t, "set retention 14 days", d.SetRecoverableSettings(RecoverableSettings{RetentionDays: 14}))

	holdID, err := d.CreateLitigationHold(LitigationHold{
		TargetType:  HoldTargetUser,
		TargetLabel: "alice@shield.test",
		Enabled:     true,
		Reason:      "Preserve evidence",
	})
	mustNoErr(t, "create alice hold", err)

	// SweepRecoverableItems must purge bob's aged item (1) and preserve all of alice's (2).
	purged, err := d.SweepRecoverableItems(time.Now())
	mustNoErr(t, "sweep recoverable items", err)
	wantEq(t, "purged only bob aged item", purged, 1)

	wantEq(t, "alice dumpster preserved", len(dumpster(t, aliceInfo.Maildir)), 2)
	wantEq(t, "bob fresh item kept", len(dumpster(t, bobInfo.Maildir)), 1)

	// DeleteUser and PurgeDomain must reject with ErrLitigationHoldActive while hold is active.
	if _, delErr := d.DeleteUser("alice@shield.test", true); !errors.Is(delErr, ErrLitigationHoldActive) {
		t.Fatalf("DeleteUser err = %v, want ErrLitigationHoldActive", delErr)
	}
	if _, purgeErr := d.PurgeDomain(domID, true); !errors.Is(purgeErr, ErrLitigationHoldActive) {
		t.Fatalf("PurgeDomain err = %v, want ErrLitigationHoldActive", purgeErr)
	}

	// Org hold blocks DeleteOrg as well.
	orgHoldID, err := d.CreateLitigationHold(LitigationHold{
		TargetType:  HoldTargetOrg,
		TargetLabel: "ProtectedOrg",
		Enabled:     true,
	})
	mustNoErr(t, "create org hold", err)
	if _, orgErr := d.DeleteOrg(orgID); !errors.Is(orgErr, ErrLitigationHoldActive) {
		t.Fatalf("DeleteOrg err = %v, want ErrLitigationHoldActive", orgErr)
	}

	// Removing holds unlocks user deletion, domain purge, and org deletion.
	removedHold, err := d.DeleteLitigationHold(holdID)
	mustNoErr(t, "remove alice hold", err)
	wantEq(t, "removedHold", removedHold, true)
	removedOrgHold, err := d.DeleteLitigationHold(orgHoldID)
	mustNoErr(t, "remove org hold", err)
	wantEq(t, "removedOrgHold", removedOrgHold, true)

	purgedDomain, err := d.PurgeDomain(domID, true)
	mustNoErr(t, "purge domain after hold release", err)
	wantEq(t, "purgedDomain", purgedDomain, true)

	deletedOrg, err := d.DeleteOrg(orgID)
	mustNoErr(t, "delete org after hold release", err)
	wantEq(t, "deletedOrg", deletedOrg, true)
}
