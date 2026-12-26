package relay

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openSafetyNetTestSpool(t *testing.T) *Spool {
	t.Helper()
	sp, err := Open(filepath.Join(t.TempDir(), "spool.sqlite3"))
	if err != nil {
		t.Fatalf("open spool: %v", err)
	}
	t.Cleanup(func() {
		if cerr := sp.Close(); cerr != nil {
			t.Errorf("close spool: %v", cerr)
		}
	})
	return sp
}

func assertSafetyNetValidation(t *testing.T, sp *Spool, raw []byte) {
	t.Helper()
	badID, badKind := sp.RecordSafetyNet(SafetyNetRecordInput{Kind: "bogus", Recipient: "b@two.test", Body: raw})
	if badKind == nil || badID != 0 {
		t.Fatalf("invalid kind = (%d, %v), want error", badID, badKind)
	}
	bigID, tooBig := sp.RecordSafetyNet(SafetyNetRecordInput{Kind: SafetyNetKindLocal, Recipient: "b@two.test", Body: raw, MaxMessageBytes: 10})
	if !errors.Is(tooBig, ErrSafetyNetCapacity) || bigID != 0 {
		t.Fatalf("oversized = (%d, %v), want ErrSafetyNetCapacity", bigID, tooBig)
	}
}

func assertSafetyNetRecordAndList(t *testing.T, sp *Spool, raw []byte, now time.Time) (int64, int64) {
	t.Helper()
	id1, err := sp.RecordSafetyNet(SafetyNetRecordInput{
		Kind: SafetyNetKindLocal, NodeID: 1, EnvelopeFrom: "a@one.test", Recipient: "b@two.test",
		Body: raw, DeliveredAt: now.Add(-2 * time.Hour), Retention: 48 * time.Hour, MaxStorageBytes: 4096,
	})
	if err != nil {
		t.Fatalf("record id1: %v", err)
	}
	id2, err := sp.RecordSafetyNet(SafetyNetRecordInput{
		Kind: SafetyNetKindRelay, NodeID: 2, EnvelopeFrom: "a@one.test", Recipient: "c@ext.test",
		Body: raw, TargetHost: "mx.ext.test", SourceQueueID: 99, DeliveredAt: now, Retention: 48 * time.Hour, MaxStorageBytes: 4096,
	})
	if err != nil {
		t.Fatalf("record active: %v", err)
	}
	items, err := sp.ListSafetyNet(SafetyNetFilter{Kind: SafetyNetKindRelay, RecipientDomain: "ext.test"})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(items) != 1 || items[0].ID != id2 || len(items[0].Body) != 0 || items[0].MessageID != "<sn1@one.test>" {
		t.Fatalf("items = %+v", items)
	}
	return id1, id2
}

func assertSafetyNetReplayAndGet(t *testing.T, sp *Spool, id2 int64, raw []byte, now time.Time) {
	t.Helper()
	if merr := sp.MarkSafetyNetReplayed(id2, now); merr != nil {
		t.Fatalf("mark replayed: %v", merr)
	}
	got, found, err := sp.GetSafetyNet(id2, true)
	if err != nil || !found || !bytes.Equal(got.Body, raw) || got.ReplayCount != 1 {
		t.Fatalf("get = %+v found=%t err=%v", got, found, err)
	}
	if got.IntegrityOK == nil || !*got.IntegrityOK {
		t.Fatalf("expected IntegrityOK=true, got %+v", got.IntegrityOK)
	}
}

func assertSafetyNetPurge(t *testing.T, sp *Spool, id1 int64, now time.Time) {
	t.Helper()
	expRes, eerr := sp.db.Exec(`UPDATE safety_net SET expires_at = ? WHERE id = ?`, now.Add(-time.Minute).Unix(), id1)
	if eerr != nil || expRes == nil {
		t.Fatalf("expire id1: %v", eerr)
	}
	purged, err := sp.PurgeExpiredSafetyNet(now)
	if err != nil || purged != 1 {
		t.Fatalf("purged=%d err=%v, want 1", purged, err)
	}
	gone, stillFound, gerr := sp.GetSafetyNet(id1, false)
	if gerr != nil || stillFound || gone.ID != 0 {
		t.Fatalf("expected id1 purged, got id=%d found=%t err=%v", gone.ID, stillFound, gerr)
	}
}

func assertSafetyNetCorrupt(t *testing.T, sp *Spool, id2 int64) {
	t.Helper()
	corruptRes, uerr := sp.db.Exec(`UPDATE safety_net SET sha256 = ? WHERE id = ?`, "0000000000000000000000000000000000000000000000000000000000000000", id2)
	if uerr != nil || corruptRes == nil {
		t.Fatalf("corrupt digest: %v", uerr)
	}
	badEntry, badFound, cerr := sp.GetSafetyNet(id2, true)
	if !errors.Is(cerr, ErrSafetyNetCorrupt) || !badFound || badEntry.ID != id2 {
		t.Fatalf("corrupt = (%d, %t, %v), want ErrSafetyNetCorrupt", badEntry.ID, badFound, cerr)
	}
}

func TestSafetyNetLifecycleQuotaAndIntegrity(t *testing.T) {
	sp := openSafetyNetTestSpool(t)
	now := time.Now().UTC().Truncate(time.Second)
	raw := []byte("From: a@one.test\r\nTo: b@two.test\r\nMessage-ID: <sn1@one.test>\r\nSubject: Recovery\r\n\r\nhello world\r\n")

	assertSafetyNetValidation(t, sp, raw)
	id1, id2 := assertSafetyNetRecordAndList(t, sp, raw, now)
	assertSafetyNetReplayAndGet(t, sp, id2, raw, now)
	assertSafetyNetPurge(t, sp, id1, now)
	assertSafetyNetCorrupt(t, sp, id2)

	if st, serr := sp.SafetyNetStats(now); serr != nil || st.TotalCount != 1 {
		t.Fatalf("stats = %+v err=%v", st, serr)
	}
	if del, derr := sp.DeleteSafetyNet(id2); derr != nil || !del {
		t.Fatalf("delete = (%t, %v)", del, derr)
	}
}
