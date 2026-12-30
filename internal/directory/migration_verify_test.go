package directory

import (
	"testing"
	"time"
)

func TestMigrationVerificationCRUDAndValidation(t *testing.T) {
	// Source: Shadow Parity verification persistence contract (non-nil empty list, domain scope, hostile inputs).
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	assertMigrationVerifyValidation(t, d)
	id := createSampleMigrationVerification(t, d)
	assertMigrationVerifyScope(t, d, id)
	assertMigrationVerifyDelete(t, d, id)
}

func assertMigrationVerifyValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	empty, err := d.ListMigrationVerifications(MigrationVerificationFilter{AllDomains: true})
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v err=%v", empty, err)
	}
	badCases := []MigrationVerification{
		{DomainID: 1, SourceKind: "exchange_ews", TargetEmail: "alice@example.test", Status: MigrationVerifyStatusPass},
		{DomainID: 1, SourceKind: MigrationVerifySourceIMAP, TargetEmail: "alice@example.test", Status: "bad"},
		{DomainID: 1, SourceKind: MigrationVerifySourcePST, TargetEmail: "alice@example.test", Status: MigrationVerifyStatusPass, SizeTolerancePct: 120},
	}
	for _, tc := range badCases {
		if _, err := d.CreateMigrationVerification(tc); err == nil {
			t.Fatalf("expected rejection for invalid verification row: %+v", tc)
		}
	}
}

func createSampleMigrationVerification(t *testing.T, d *SQLDirectory) int64 {
	t.Helper()
	now := time.Now().UnixMilli()
	id, err := d.CreateMigrationVerification(MigrationVerification{
		DomainID: 11, JobID: 7, SourceKind: MigrationVerifySourceIMAP, SourceRef: "imap.old.test",
		TargetEmail: "alice@example.test", Status: MigrationVerifyStatusDrift, Passed: false,
		DeepMode: true, SizeToleranceBytes: 64, SizeTolerancePct: 1.5,
		FoldersMatched: 2, FoldersMissing: 1, MessagesMatched: 10, MessagesMissing: 1,
		SourceBytes: 2048, TargetBytes: 1800, ReportJSON: `{"passed":false}`, Actor: "admin",
		StartedAt: now - 500, FinishedAt: now,
	})
	if err != nil || id <= 0 {
		t.Fatalf("CreateMigrationVerification failed: id=%d err=%v", id, err)
	}
	return id
}

func assertMigrationVerifyScope(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	got, found, err := d.GetMigrationVerification(id)
	if err != nil || !found {
		t.Fatalf("GetMigrationVerification missing: found=%t err=%v", found, err)
	}
	if !got.DeepMode || got.FoldersMissing != 1 || got.Status != MigrationVerifyStatusDrift {
		t.Fatalf("GetMigrationVerification unexpected: %+v", got)
	}
	assertMigrationVerifyListScope(t, d, id)
}

func assertMigrationVerifyListScope(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	otherDom, err := d.ListMigrationVerifications(MigrationVerificationFilter{DomainIDs: []int64{99}})
	if err != nil || otherDom == nil || len(otherDom) != 0 {
		t.Fatalf("domain-scoped list leaked row: %+v err=%v", otherDom, err)
	}
	sameDom, err := d.ListMigrationVerifications(MigrationVerificationFilter{DomainIDs: []int64{11}, TargetEmail: "ALICE@EXAMPLE.TEST", JobID: 7})
	if err != nil || len(sameDom) != 1 || sameDom[0].ID != id {
		t.Fatalf("expected 1 matching verification, got %+v err=%v", sameDom, err)
	}
}

func assertMigrationVerifyDelete(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	ok, err := d.DeleteMigrationVerification(id)
	if err != nil || !ok {
		t.Fatalf("DeleteMigrationVerification failed: ok=%t err=%v", ok, err)
	}
	if _, found, err := d.GetMigrationVerification(id); err != nil || found {
		t.Fatalf("expected deleted record gone: found=%t err=%v", found, err)
	}
}
