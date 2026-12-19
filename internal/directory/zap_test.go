package directory

import (
	"errors"
	"testing"
	"time"
)

func TestZAPSettingsValidationAndClamAVBaseline(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	assertDefaultZAPSettings(t, d)
	assertZAPSettingsRejectInvalid(t, d)
	if err := d.UpdateZAPClamAVState("ClamAV 1.4.2/27481/Thu Dec 19 04:20:00 2026", 1700000000); err != nil {
		t.Fatalf("UpdateZAPClamAVState: %v", err)
	}
	if err := d.SetZAPSettings(ZAPSettings{Enabled: true, AutoClamAVEnabled: false, DefaultAction: ZAPActionSoftDelete, LookbackHours: 72, PollIntervalSeconds: 600}); err != nil {
		t.Fatalf("SetZAPSettings valid: %v", err)
	}
	assertZAPSettingsPreservedBaseline(t, d)
}

func assertDefaultZAPSettings(t *testing.T, d *SQLDirectory) {
	t.Helper()
	def, err := d.GetZAPSettings()
	if err != nil || !def.Enabled || !def.AutoClamAVEnabled {
		t.Fatalf("unexpected default ZAP toggles: %+v err=%v", def, err)
	}
	if def.DefaultAction != ZAPActionQuarantine || def.LookbackHours != DefaultZAPLookbackHours {
		t.Fatalf("unexpected default ZAP values: %+v", def)
	}
}

func assertZAPSettingsPreservedBaseline(t *testing.T, d *SQLDirectory) {
	t.Helper()
	got, err := d.GetZAPSettings()
	if err != nil || got.DefaultAction != ZAPActionSoftDelete || got.LookbackHours != 72 {
		t.Fatalf("SetZAPSettings dropped fields: %+v err=%v", got, err)
	}
	if got.LastClamAVVersion != "ClamAV 1.4.2/27481/Thu Dec 19 04:20:00 2026" || got.LastClamAVScanAt != 1700000000 {
		t.Fatalf("SetZAPSettings clobbered ClamAV state: %+v", got)
	}
}

func assertZAPSettingsRejectInvalid(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []ZAPSettings{
		{DefaultAction: "delete_forever", LookbackHours: 48, PollIntervalSeconds: 300},
		{DefaultAction: ZAPActionQuarantine, LookbackHours: 0, PollIntervalSeconds: 300},
		{DefaultAction: ZAPActionQuarantine, LookbackHours: 900, PollIntervalSeconds: 300},
		{DefaultAction: ZAPActionQuarantine, LookbackHours: 48, PollIntervalSeconds: 5},
	}
	for i := range bad {
		if err := d.SetZAPSettings(bad[i]); !errors.Is(err, ErrInvalidZAPSettings) {
			t.Fatalf("expected ErrInvalidZAPSettings for %+v, got %v", bad[i], err)
		}
	}
}

func TestZAPJobsItemsScopeAndRollback(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	domA := mustCreateDomain(t, d, t.TempDir(), "zap-a.test")
	domB := mustCreateDomain(t, d, t.TempDir(), "zap-b.test")
	jobA := mustCreateZAPJob(t, d, domA, "alice@zap-a.test")
	jobB := mustCreateZAPJob(t, d, domB, "bob@zap-b.test")

	empty, err := d.ListZAPJobs(ZAPJobFilter{})
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty scope must fail closed: len=%d err=%v", len(empty), err)
	}
	scoped, err := d.ListZAPJobs(ZAPJobFilter{DomainIDs: []int64{domA}})
	if err != nil || len(scoped) != 1 || scoped[0].ID != jobA {
		t.Fatalf("domain scope mismatch: got=%+v want=%d err=%v", scoped, jobA, err)
	}
	assertZAPRollbackLifecycle(t, d, jobA, jobB, domA)
}

func mustCreateZAPJob(t *testing.T, d *SQLDirectory, domID int64, actor string) int64 {
	t.Helper()
	id, err := d.CreateZAPJob(ZAPJob{
		TriggerType:   ZAPTriggerManual,
		Action:        ZAPActionQuarantine,
		ScopeType:     ZAPScopeDomain,
		ScopeDomainID: domID,
		CriteriaJSON:  EncodeZAPCriteria(ZAPCriteria{Senders: []string{"bad@evil.test"}}),
		RequestedBy:   actor,
		StartedAt:     time.Now().Unix(),
	})
	if err != nil || id <= 0 {
		t.Fatalf("CreateZAPJob failed: id=%d err=%v", id, err)
	}
	return id
}

func assertZAPRollbackLifecycle(t *testing.T, d *SQLDirectory, jobA, jobB, domA int64) {
	t.Helper()
	itemID, err := d.AddZAPJobItem(ZAPJobItem{
		JobID: jobA, Mailbox: "alice@zap-a.test", DomainID: domA, OrigFolderID: 13,
		MessageID: 42, QuarantineID: 7, Sender: "bad@evil.test", Subject: "Phish",
		MatchReason: "sender:bad@evil.test", ActionTaken: ZAPActionQuarantine, Status: ZAPItemStatusPurged,
	})
	if err != nil || itemID <= 0 {
		t.Fatalf("AddZAPJobItem: id=%d err=%v", itemID, err)
	}
	if err := d.FinishZAPJob(ZAPJob{ID: jobA, Status: ZAPJobStatusCompleted, MailboxesScan: 1, MessagesScan: 2, MessagesMatched: 1, MessagesPurged: 1}); err != nil {
		t.Fatalf("FinishZAPJob: %v", err)
	}
	assertZAPJobRolledBack(t, d, jobA, itemID, jobB)
}

func assertZAPJobRolledBack(t *testing.T, d *SQLDirectory, jobA, itemID, jobB int64) {
	t.Helper()
	ok, err := d.MarkZAPItemRolledBack(itemID, "admin@zap-a.test", time.Now().Unix())
	if err != nil || !ok {
		t.Fatalf("MarkZAPItemRolledBack: ok=%v err=%v", ok, err)
	}
	updated, err := d.UpdateZAPJobRollbackCounts(jobA)
	if err != nil || updated.Status != ZAPJobStatusRolledBack || updated.RolledBackCount != 1 {
		t.Fatalf("UpdateZAPJobRollbackCounts: %+v err=%v", updated, err)
	}
	all, err := d.ListZAPJobs(ZAPJobFilter{AllScopes: true})
	if err != nil || len(all) != 2 || all[0].ID != jobB {
		t.Fatalf("ListZAPJobs all mismatch: %+v err=%v", all, err)
	}
}
