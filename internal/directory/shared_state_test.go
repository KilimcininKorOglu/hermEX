package directory

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"time"
)

func setupSharedStateTest(t *testing.T) *SQLDirectory {
	t.Helper()
	db := openTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanTables(t, db)
	return d
}

func TestSharedQuarantineAndModerationPayloadsCascade(t *testing.T) {
	d := setupSharedStateTest(t)

	qid, err := d.QuarantineMessage(QuarantineEntry{
		Direction:  "inbound",
		MailFrom:   "bad@evil.test",
		Recipients: []string{"alice@example.test"},
		Subject:    "EICAR",
		VirusName:  "Eicar-Signature",
		DomainID:   1,
		CreatedAt:  1000,
	})
	mustNoErr(t, "QuarantineMessage", err)
	mustNoErr(t, "SaveQuarantinePayload", d.SaveQuarantinePayload(qid, []byte("raw-virus-eml"), 1000))
	if badErr := d.SaveQuarantinePayload(0, []byte("x"), 1); badErr == nil {
		t.Fatal("expected non-positive quarantine_id to fail")
	}
	qraw, ok, err := d.GetQuarantinePayload(qid)
	mustNoErr(t, "GetQuarantinePayload", err)
	wantEq(t, "quarantine payload found", ok, true)
	wantEq(t, "quarantine payload body", string(qraw), "raw-virus-eml")
	mustNoErr(t, "DeleteQuarantine", d.DeleteQuarantine(qid))
	qAfter, okAfter, err := d.GetQuarantinePayload(qid)
	mustNoErr(t, "GetQuarantinePayload after cascade", err)
	wantEq(t, "quarantine cascade gone", okAfter, false)
	wantEq(t, "quarantine bytes nil", len(qAfter), 0)

	mid, err := d.EnqueueModeration(ModerationEntry{
		RuleID: 1, RuleName: "Hold", ScopeType: "global", Direction: "any",
		MailFrom: "a@example.test", Recipients: []string{"b@example.test"},
		CreatedAt: 2000, ExpiresAt: 5000,
	})
	mustNoErr(t, "EnqueueModeration", err)
	mustNoErr(t, "SaveModerationPayload", d.SaveModerationPayload(mid, []byte("raw-mod-eml"), 2000))
	mraw, ok, err := d.GetModerationPayload(mid)
	mustNoErr(t, "GetModerationPayload", err)
	wantEq(t, "moderation payload found", ok, true)
	wantEq(t, "moderation payload body", string(mraw), "raw-mod-eml")
	mustNoErr(t, "DeleteModerationPayload", d.DeleteModerationPayload(mid))
	mAfter, okModAfter, err := d.GetModerationPayload(mid)
	mustNoErr(t, "GetModerationPayload after delete", err)
	wantEq(t, "moderation payload gone", okModAfter, false)
	wantEq(t, "moderation bytes nil", len(mAfter), 0)
}

func TestSharedAntispamArtifactsLifecycle(t *testing.T) {
	d := setupSharedStateTest(t)

	if err := func() error {
		sig, err := d.SaveAntispamArtifact("bad_kind", []byte("x"), 1)
		if err != nil {
			return err
		}
		return errors.New("unexpected save: " + sig.Kind)
	}(); err == nil {
		t.Fatal("expected invalid kind to fail")
	}

	seeded, err := d.SeedAntispamArtifactIfEmpty(AntispamArtifactSARules, []byte("body R1 /foo/\n"), 100)
	mustNoErr(t, "SeedAntispamArtifactIfEmpty 1", err)
	wantEq(t, "seeded first time", seeded, true)
	seededAgain, err := d.SeedAntispamArtifactIfEmpty(AntispamArtifactSARules, []byte("body R2 /bar/\n"), 200)
	mustNoErr(t, "SeedAntispamArtifactIfEmpty 2", err)
	wantEq(t, "second seed ignored", seededAgain, false)

	meta1, err := d.SaveAntispamArtifact(AntispamArtifactBayesModel, []byte(`{"spam_msgs":1}`), 300)
	mustNoErr(t, "SaveAntispamArtifact v1", err)
	wantEq(t, "version v1", meta1.Version, int64(1))
	meta2, err := d.SaveAntispamArtifact(AntispamArtifactBayesModel, []byte(`{"spam_msgs":2}`), 400)
	mustNoErr(t, "SaveAntispamArtifact v2", err)
	wantEq(t, "version bumped", meta2.Version, int64(2))

	body, metaGot, ok, err := d.GetAntispamArtifact(AntispamArtifactBayesModel)
	mustNoErr(t, "GetAntispamArtifact", err)
	wantEq(t, "artifact found", ok, true)
	wantEq(t, "artifact body", string(body), `{"spam_msgs":2}`)
	wantEq(t, "artifact sha match", metaGot.SHA256, meta2.SHA256)
}

func TestSharedOABFilesAndNotifyEvents(t *testing.T) {
	d := setupSharedStateTest(t)
	guidA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	guidB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

	mustNoErr(t, "PutOABFile xml", d.PutOABFile(OABFile{OABGUID: guidA, Filename: "oab.xml", Body: []byte("<OAB/>"), UpdatedAt: 10}))
	mustNoErr(t, "PutOABFile lzx", d.PutOABFile(OABFile{OABGUID: guidA, Filename: "x-data-1.lzx", Body: []byte("LZX"), UpdatedAt: 11}))
	mustNoErr(t, "PutOABFile snap", d.PutOABFile(OABFile{OABGUID: guidA, IsSnap: true, Filename: "x-full-1.raw", Body: []byte("RAW"), UpdatedAt: 11}))
	mustNoErr(t, "PutOABFile orphan", d.PutOABFile(OABFile{OABGUID: guidB, Filename: "oab.xml", Body: []byte("<OAB/>"), UpdatedAt: 12}))

	has, err := d.HasOABFile(guidA, false, "oab.xml")
	mustNoErr(t, "HasOABFile", err)
	wantEq(t, "has oab.xml", has, true)
	f, ok, err := d.GetOABFile(guidA, true, "x-full-1.raw")
	mustNoErr(t, "GetOABFile snap", err)
	wantEq(t, "snap ok", ok, true)
	wantEq(t, "snap body", string(f.Body), "RAW")

	mustNoErr(t, "DeleteOABFilesExcept", d.DeleteOABFilesExcept(guidA, false, []string{"oab.xml"}))
	names, err := d.ListOABFiles(guidA, false)
	mustNoErr(t, "ListOABFiles", err)
	if !slices.Equal(names, []string{"oab.xml"}) {
		t.Fatalf("ListOABFiles = %v, want [oab.xml]", names)
	}
	mustNoErr(t, "DeleteOrphanOABFiles", d.DeleteOrphanOABFiles([]string{guidA}))
	orphanHas, err := d.HasOABFile(guidB, false, "oab.xml")
	mustNoErr(t, "orphan gone", err)
	wantEq(t, "orphan removed", orphanHas, false)

	mustNoErr(t, "InsertNotifyEvent 1", d.InsertNotifyEvent(NotifyEventRow{Mailbox: "/m/a", Op: "create", CN: 5, Origin: "n1", CreatedAt: 100}))
	mustNoErr(t, "InsertNotifyEvent 2", d.InsertNotifyEvent(NotifyEventRow{Mailbox: "/m/b", Op: "flags", CN: 6, Origin: "n2", CreatedAt: 200}))
	evs, err := d.ListNotifyEventsAfter(0, 10)
	mustNoErr(t, "ListNotifyEventsAfter", err)
	wantEq(t, "notify event count", len(evs), 2)
	mustNoErr(t, "PruneNotifyEvents", d.PruneNotifyEvents(150))
	evsAfter, err := d.ListNotifyEventsAfter(0, 10)
	mustNoErr(t, "ListNotifyEventsAfter prune", err)
	wantEq(t, "notify pruned count", len(evsAfter), 1)
	wantEq(t, "remaining origin", evsAfter[0].Origin, "n2")
}

func TestSharedACMEStorageWrapListStatLock(t *testing.T) {
	d := setupSharedStateTest(t)
	d.SetKeySecret([]byte("cluster-acme-wrapping-secret-32b"))
	ctx := context.Background()

	if err := d.SetACMEValue(ctx, "../bad", []byte("x"), 1); err == nil {
		t.Fatal("expected traversal ACME key to fail")
	}
	certBytes := []byte("PEM-CERT-BYTES")
	keyBytes := []byte("PRIVATE-KEY-BYTES")
	mustNoErr(t, "SetACMEValue cert", d.SetACMEValue(ctx, "acme/ca/sites/m.test/m.crt", certBytes, 1000))
	mustNoErr(t, "SetACMEValue key", d.SetACMEValue(ctx, "acme/ca/sites/m.test/m.key", keyBytes, 1005))

	gotCert, err := d.GetACMEValue(ctx, "acme/ca/sites/m.test/m.crt")
	mustNoErr(t, "GetACMEValue cert", err)
	if !bytes.Equal(gotCert, certBytes) {
		t.Fatalf("cert mismatch: got %q, want %q", gotCert, certBytes)
	}
	var rawStored []byte
	mustNoErr(t, "raw stored scan", d.db.QueryRow(`SELECT v FROM acme_storage WHERE k = ?`, "acme/ca/sites/m.test/m.key").Scan(&rawStored))
	if bytes.Contains(rawStored, keyBytes) {
		t.Fatal("expected acme_storage value to be wrapped when key_secret is set")
	}

	d.SetKeySecret([]byte("wrong-secret"))
	if _, err := d.GetACMEValue(ctx, "acme/ca/sites/m.test/m.key"); err == nil {
		t.Fatal("expected wrong key_secret to refuse unwrapping")
	}
	d.SetKeySecret([]byte("cluster-acme-wrapping-secret-32b"))

	assertACMEListStatLock(t, d, ctx)
}

func assertACMEListStatLock(t *testing.T, d *SQLDirectory, ctx context.Context) {
	t.Helper()
	stTerm, err := d.StatACMEValue(ctx, "acme/ca/sites/m.test/m.crt")
	mustNoErr(t, "StatACMEValue terminal", err)
	wantEq(t, "terminal flag", stTerm.IsTerminal, true)
	wantEq(t, "terminal size", stTerm.Size, int64(len("PEM-CERT-BYTES")))

	stDir, err := d.StatACMEValue(ctx, "acme/ca/sites")
	mustNoErr(t, "StatACMEValue dir", err)
	wantEq(t, "dir non-terminal", stDir.IsTerminal, false)

	nonRec, err := d.ListACMEKeys(ctx, "acme/ca", false)
	mustNoErr(t, "ListACMEKeys non-recursive", err)
	if !slices.Equal(nonRec, []string{"acme/ca/sites"}) {
		t.Fatalf("nonRec = %v, want [acme/ca/sites]", nonRec)
	}

	rel, err := d.AcquireACMELock(ctx, "issue:m.test")
	mustNoErr(t, "AcquireACMELock", err)
	ctxShort, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	if rel2, err := d.AcquireACMELock(ctxShort, "issue:m.test"); err == nil {
		if rErr := rel2(); rErr != nil {
			t.Errorf("rel2: %v", rErr)
		}
		t.Fatal("expected second concurrent AcquireACMELock on another conn to block and timeout")
	}
	mustNoErr(t, "ReleaseACMELock", rel())

	mustNoErr(t, "DeleteACMEPrefix", d.DeleteACMEPrefix(ctx, "acme/ca/sites"))
	if _, err := d.StatACMEValue(ctx, "acme/ca/sites/m.test/m.crt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist after DeleteACMEPrefix, got %v", err)
	}
}
