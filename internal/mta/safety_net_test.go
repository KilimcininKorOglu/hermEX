package mta

import (
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

type fakeSafetyNetStore struct {
	mu      sync.Mutex
	records []relay.SafetyNetRecordInput
}

func (f *fakeSafetyNetStore) RecordSafetyNet(in relay.SafetyNetRecordInput) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, in)
	return int64(len(f.records)), nil
}

func assertSafetyNetReplayBehavior(t *testing.T, acc directory.StaticAccounts, store *fakeSafetyNetStore, raw []byte, now time.Time, skipExisting, wantSkipped bool) {
	t.Helper()
	skipped, unres, rerr := DeliverSafetyNetReplay(acc, "bob@two.test", "alice@one.test", raw, now, skipExisting)
	if rerr != nil || unres || skipped != wantSkipped {
		t.Fatalf("replay(skip=%t) = (skipped=%t unres=%t err=%v), want skipped=%t", skipExisting, skipped, unres, rerr, wantSkipped)
	}
	if len(store.records) != 1 {
		t.Fatalf("expected no recapture on replay, got %d", len(store.records))
	}
}

func TestSafetyNetCaptureAndReplayDedup(t *testing.T) {
	store := &fakeSafetyNetStore{}
	EnableSafetyNet(store, 3, nil)
	t.Cleanup(DisableSafetyNet)
	UpdateSafetyNetPolicy(SafetyNetPolicy{
		Enabled: true, Retention: 24 * time.Hour, MaxMessageBytes: 1024 * 1024, MaxStorageBytes: 10 * 1024 * 1024,
	})

	mb := t.TempDir()
	acc := directory.StaticAccounts{"alice@one.test": {MailboxPath: mb}}
	raw := []byte("From: bob@two.test\r\nTo: alice@one.test\r\nMessage-ID: <sn-mta@two.test>\r\nSubject: Hi\r\n\r\nbody\r\n")
	now := time.Now().UTC()

	unresolved, err := Deliver(acc, "bob@two.test", []string{"alice@one.test"}, raw, now)
	if err != nil || len(unresolved) != 0 {
		t.Fatalf("Deliver = (%v, %v)", unresolved, err)
	}
	if len(store.records) != 1 || store.records[0].Kind != relay.SafetyNetKindLocal || store.records[0].NodeID != 3 {
		t.Fatalf("captured = %+v", store.records)
	}

	assertSafetyNetReplayBehavior(t, acc, store, raw, now, true, true)
	assertSafetyNetReplayBehavior(t, acc, store, raw, now, false, false)

	UpdateSafetyNetPolicy(SafetyNetPolicy{Enabled: false, Retention: 24 * time.Hour})
	CaptureRelaySafetyNet(relay.Item{From: "a@one.test", Recipient: "b@ext.test", Body: raw}, "mx.ext.test", now)
	if len(store.records) != 1 {
		t.Fatalf("expected disabled capture to be skipped, got %d", len(store.records))
	}
}

func TestEnableSafetyNetRejectsTypedNilSpool(t *testing.T) {
	var nilSpool *relay.Spool
	EnableSafetyNet(nilSpool, 0, nil)
	t.Cleanup(DisableSafetyNet)
	if safetyNetRT.Load() != nil {
		t.Fatal("expected typed-nil *relay.Spool to leave safetyNetRT nil")
	}
	CaptureLocalSafetyNet("a@one.test", "b@one.test", []byte("From: a@one.test\r\n\r\nhi\r\n"), time.Now().UTC())
}
