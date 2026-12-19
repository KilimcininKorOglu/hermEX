package directory

import (
	"strings"
	"testing"
	"time"
)

func setupWORMTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	dir := setupWebhookTestDir(t)
	cleanWORMTables(t, dir)
	t.Cleanup(func() { cleanWORMTables(t, dir) })
	return dir
}

func cleanWORMTables(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	for _, stmt := range []string{
		`DELETE FROM worm_records`,
		`DELETE FROM worm_queue`,
		`DELETE FROM worm_policies`,
		`DELETE FROM worm_targets`,
	} {
		if _, err := dir.db.Exec(stmt); err != nil {
			t.Fatalf("clean worm table (%s): %v", stmt, err)
		}
	}
}

func TestWORMTargetWrappingLockedDeleteAndValidation(t *testing.T) {
	dir := setupWORMTestDir(t)
	bad := NormalizeWORMTarget(WORMTarget{Name: "Bad", Kind: "s3", S3Endpoint: "ftp://bad", S3Bucket: "b", TSAMode: "external", TSAURL: "https://tsa.example"})
	if err := ValidateWORMTarget(bad); err == nil {
		t.Fatalf("expected invalid s3 scheme to fail")
	}
	tgt, err := dir.CreateWORMTarget(WORMTarget{
		Name: "Vault S3", Kind: WORMTargetKindS3, Enabled: true,
		S3Endpoint: "https://s3.example.com", S3Bucket: "worm-bkt",
		S3AccessKey: "AKIA_SECRET_KEY", S3SecretKey: "SUPER_SECRET_S3",
		LockMode: WORMLockModeCompliance, DefaultRetentionDays: 2555,
		TSAMode: WORMTSAModeSelfSigned, CreatedBy: "sys",
	})
	if err != nil {
		t.Fatalf("CreateWORMTarget: %v", err)
	}
	if !tgt.S3AccessKeySet || !tgt.S3SecretKeySet {
		t.Fatalf("expected secret flags set")
	}
	var rawEnc string
	if qErr := dir.db.QueryRow(`SELECT s3_secret_key_enc FROM worm_targets WHERE id = ?`, tgt.ID).Scan(&rawEnc); qErr != nil {
		t.Fatal(qErr)
	}
	if strings.Contains(rawEnc, "SUPER_SECRET_S3") || !strings.HasPrefix(rawEnc, "enc:v1:") {
		t.Fatalf("secret key was not wrapped at rest: %q", rawEnc)
	}
	assertWORMLockedTargetDeleteAndChain(t, dir, tgt.ID)
}

func assertWORMLockedTargetDeleteAndChain(t *testing.T, dir *SQLDirectory, targetID int64) {
	t.Helper()
	now := time.Now().UTC().Unix()
	qID, err := dir.EnqueueWORMItem(WORMQueueItem{
		TargetID: targetID, SourceType: WORMSourceJournaling,
		Sender: "a@example.com", Recipients: []string{"b@example.com"},
		RawEML: []byte("From: a@example.com\r\nTo: b@example.com\r\n\r\nhello\r\n"),
	})
	if err != nil {
		t.Fatalf("EnqueueWORMItem: %v", err)
	}
	rec, err := dir.MarkWORMQueueSealed(qID, WORMRecord{
		TargetID: targetID, SourceType: WORMSourceJournaling, SHA256: strings.Repeat("a", 64),
		ObjectKey: "journaling/1.eml", ManifestKey: "journaling/1.manifest.json",
		LockMode: WORMLockModeCompliance, RetainUntil: now + 3600, TSAMode: WORMTSAModeNone, SealedAt: now,
	})
	if err != nil {
		t.Fatalf("MarkWORMQueueSealed: %v", err)
	}
	if _, dErr := dir.DeleteWORMTarget(targetID); dErr == nil || !strings.Contains(dErr.Error(), "COMPLIANCE") {
		t.Fatalf("expected COMPLIANCE target delete refusal, got %v", dErr)
	}
	assertWORMRetentionAndChain(t, dir, targetID, rec.ID, now)
}

func assertWORMRetentionAndChain(t *testing.T, dir *SQLDirectory, targetID, recID, now int64) {
	t.Helper()
	if _, sErr := dir.ExtendWORMRecordRetention(recID, now+100); sErr == nil || !strings.Contains(sErr.Error(), "shortened") {
		t.Fatalf("expected retention shorten refusal, got %v", sErr)
	}
	if ok, eErr := dir.ExtendWORMRecordRetention(recID, now+7200); eErr != nil || !ok {
		t.Fatalf("ExtendWORMRecordRetention failed: ok=%v err=%v", ok, eErr)
	}
	chk, cErr := dir.VerifyWORMHashChain(targetID)
	if cErr != nil || !chk.OK || chk.Count != 1 {
		t.Fatalf("VerifyWORMHashChain mismatch: chk=%+v err=%v", chk, cErr)
	}
}

func TestWORMQueueRetryDeadLetterAndTamperedChain(t *testing.T) {
	dir := setupWORMTestDir(t)
	tgt, err := dir.CreateWORMTarget(WORMTarget{
		Name: "Local Vault", Kind: WORMTargetKindLocal, Enabled: true,
		LocalPath: t.TempDir(), LockMode: WORMLockModeGovernance, TSAMode: WORMTSAModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	assertWORMQueueDeadLetter(t, dir, tgt.ID, now)
	assertWORMTamperedChain(t, dir, tgt.ID, now)
}

func assertWORMQueueDeadLetter(t *testing.T, dir *SQLDirectory, targetID, now int64) {
	t.Helper()
	qID, err := dir.EnqueueWORMItem(WORMQueueItem{
		TargetID: targetID, RawEML: []byte("raw-bytes"), MaxAttempts: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.MarkWORMQueueRetry(qID, "err1", now); err != nil {
		t.Fatal(err)
	}
	if err := dir.MarkWORMQueueRetry(qID, "err2", now); err != nil {
		t.Fatal(err)
	}
	dead, err := dir.ListWORMQueue(WORMQueueDeadLetter, 10)
	if err != nil || len(dead) != 1 || dead[0].ID != qID {
		t.Fatalf("expected dead letter item: %+v err=%v", dead, err)
	}
	if n, rErr := dir.RetryWORMDeadLetters(now); rErr != nil || n != 1 {
		t.Fatalf("RetryWORMDeadLetters: n=%d err=%v", n, rErr)
	}
}

func assertWORMTamperedChain(t *testing.T, dir *SQLDirectory, targetID, now int64) {
	t.Helper()
	rec, err := dir.RecordWORMSealed(WORMRecord{
		TargetID: targetID, SourceType: WORMSourceArchive, SHA256: strings.Repeat("b", 64),
		ObjectKey: "archive/1.eml", ManifestKey: "archive/1.manifest.json",
		LockMode: WORMLockModeGovernance, RetainUntil: now + 3600, TSAMode: WORMTSAModeNone, SealedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, uErr := dir.db.Exec(`UPDATE worm_records SET sha256 = ? WHERE id = ?`, strings.Repeat("c", 64), rec.ID); uErr != nil {
		t.Fatal(uErr)
	}
	chk, err := dir.VerifyWORMHashChain(targetID)
	if err != nil || chk.OK || chk.BrokenAtID != rec.ID {
		t.Fatalf("expected tampered hash chain failure at %d: chk=%+v err=%v", rec.ID, chk, err)
	}
}
