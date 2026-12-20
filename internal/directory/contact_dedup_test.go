package directory

import (
	"testing"
	"time"
)

func TestContactDedupSettingsValidationAndRoundTrip(t *testing.T) {
	def := DefaultContactDedupSettings()
	if err := ValidateContactDedupSettings(def); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	bad := def
	bad.NameSimilarityThreshold = 0.2
	if err := ValidateContactDedupSettings(bad); err == nil {
		t.Fatal("expected threshold < 0.60 to fail validation")
	}
	bad = def
	bad.MaxMailScanMessages = 5000
	if err := ValidateContactDedupSettings(bad); err == nil {
		t.Fatal("expected max_mail_scan_messages > 1000 to fail validation")
	}
	bad = def
	bad.UndoRetentionDays = 0
	if err := ValidateContactDedupSettings(bad); err == nil {
		t.Fatal("expected undo_retention_days < 1 to fail validation")
	}

	d, db := freshDirectory(t)
	want := ContactDedupSettings{
		Enabled:                 true,
		AllowGALEnrichment:      true,
		AllowMailEnrichment:     false,
		AllowCrossFolder:        true,
		NameSimilarityThreshold: 0.90,
		MaxMailScanMessages:     150,
		UndoRetentionDays:       14,
	}
	mustNoErr(t, "SetContactDedupSettings", d.SetContactDedupSettings(want))
	got, found, err := d.GetContactDedupSettings()
	mustNoErr(t, "GetContactDedupSettings", err)
	if !found || got.AllowMailEnrichment || got.UndoRetentionDays != 14 || got.NameSimilarityThreshold != 0.90 {
		t.Fatalf("unexpected settings: found=%t got=%+v", found, got)
	}
	cleanTables(t, db)
}

func TestContactMergeHistoryScopingAndPrune(t *testing.T) {
	d, db := freshDirectory(t)
	now := time.Now().Unix()
	id, err := d.CreateContactMergeRecord(ContactMergeRecord{
		MailboxEmail: "alice@hermex.test",
		ActorEmail:   "alice@hermex.test",
		PrimaryID:    10,
		SecondaryIDs: []int64{11, 12},
		PrimaryName:  "Ada Lovelace",
		MergedCount:  2,
		SnapshotJSON: `{"primary_id":10}`,
		CreatedAt:    now,
		ExpiresAt:    now + 3600,
	})
	mustNoErr(t, "CreateContactMergeRecord", err)
	if _, found, err := d.GetContactMergeRecordForMailbox(id, "bob@hermex.test"); err != nil || found {
		t.Fatalf("cross-mailbox lookup must not return record: found=%t err=%v", found, err)
	}
	rec, found, err := d.GetContactMergeRecordForMailbox(id, "alice@hermex.test")
	mustNoErr(t, "GetContactMergeRecordForMailbox", err)
	if !found || rec.MergedCount != 2 || len(rec.SecondaryIDs) != 2 {
		t.Fatalf("unexpected merge record: found=%t rec=%+v", found, rec)
	}
	ok, err := d.MarkContactMergeUndone(id, "alice@hermex.test")
	mustNoErr(t, "MarkContactMergeUndone", err)
	if !ok {
		t.Fatal("expected MarkContactMergeUndone to update row")
	}
	ok2, err := d.MarkContactMergeUndone(id, "alice@hermex.test")
	mustNoErr(t, "MarkContactMergeUndone second", err)
	if ok2 {
		t.Fatal("expected second MarkContactMergeUndone to return false")
	}
	pruned, err := d.PruneContactMergeRecords(now + 7200)
	mustNoErr(t, "PruneContactMergeRecords", err)
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1", pruned)
	}
	cleanTables(t, db)
}
