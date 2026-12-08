package mta

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
)

type stubAVReleaseDir struct {
	recs     map[int64]directory.QuarantineRecord
	payloads map[int64][]byte
}

func (s *stubAVReleaseDir) GetQuarantine(id int64) (directory.QuarantineRecord, bool, error) {
	r, ok := s.recs[id]
	return r, ok, nil
}

func (s *stubAVReleaseDir) DecideAVQuarantine(id int64, expected, next, actor, reason string, when int64) (bool, error) {
	r, ok := s.recs[id]
	if !ok || r.Status != expected {
		return false, nil
	}
	r.Status = next
	r.DecidedBy = actor
	r.DecidedAt = when
	r.DecisionReason = reason
	s.recs[id] = r
	return true, nil
}

func (s *stubAVReleaseDir) GetQuarantinePayload(id int64) ([]byte, bool, error) {
	b, ok := s.payloads[id]
	return b, ok, nil
}

func TestReleaseAVQuarantineDeliversAndPreventsLoopAndDoubleRelease(t *testing.T) {
	root := t.TempDir()
	aliceStoreDir := setupTestMailboxStore(t, root, "alice")

	rawMsg := []byte("From: partner@ext.example\r\nTo: alice@acme.test\r\nSubject: Clean Report\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nHello Alice\r\n")
	dir := &stubAVReleaseDir{
		recs: map[int64]directory.QuarantineRecord{
			10: {
				ID: 10,
				QuarantineEntry: directory.QuarantineEntry{
					Direction:  "inbound",
					MailFrom:   "partner@ext.example",
					Recipients: []string{"alice@acme.test"},
					Subject:    "Clean Report",
					VirusName:  "Test-FP",
					CreatedAt:  1000,
				},
				Status: directory.AVStatusHeld,
			},
		},
		payloads: map[int64][]byte{10: rawMsg},
	}
	accounts := directory.StaticAccounts{
		"alice@acme.test": directory.Account{MailboxPath: aliceStoreDir},
	}
	sp, err := relay.Open(filepath.Join(root, "relay.sqlite3"))
	if err != nil {
		t.Fatalf("open relay: %v", err)
	}
	defer closeTestRelay(t, sp)

	now := time.Unix(1700000100, 0).UTC()
	rel, targets, err := ReleaseAVQuarantine(accounts, sp, nil, dir, nil, 10, nil, "secadmin@acme.test", "False positive confirmed", now)
	if err != nil {
		t.Fatalf("ReleaseAVQuarantine: %v", err)
	}
	if rel.Status != directory.AVStatusReleased || len(targets) != 1 || targets[0] != "alice@acme.test" {
		t.Fatalf("unexpected release result: %+v targets=%v", rel, targets)
	}
	if _, _, err := ReleaseAVQuarantine(accounts, sp, nil, dir, nil, 10, nil, "secadmin@acme.test", "dup", now); !errors.Is(err, ErrAVAlreadyDecided) {
		t.Fatalf("expected ErrAVAlreadyDecided on second release, got %v", err)
	}
	verifyDeliveredInboxContains(t, aliceStoreDir, []string{
		"X-Hermex-Quarantine-Released: id=10; actor=secadmin@acme.test;",
		"X-Forefront-Antispam-Report: SFV:SKQ;",
		"Hello Alice",
	})
}

func setupTestMailboxStore(t *testing.T, root, name string) string {
	t.Helper()
	storeDir := filepath.Join(root, name)
	st, err := objectstore.Open(storeDir)
	if err != nil {
		t.Fatalf("open %s store: %v", name, err)
	}
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close initial %s store: %v", name, cErr)
	}
	return storeDir
}

func closeTestRelay(t *testing.T, sp *relay.Spool) {
	t.Helper()
	if cErr := sp.Close(); cErr != nil {
		t.Errorf("close relay: %v", cErr)
	}
}

func verifyDeliveredInboxContains(t *testing.T, storeDir string, want []string) {
	t.Helper()
	st, err := objectstore.OpenExisting(storeDir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("list inbox len=%d err=%v", len(msgs), err)
	}
	delivered, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), msgs[0].UID)
	if err != nil {
		t.Fatalf("read delivered raw: %v", err)
	}
	text := string(delivered)
	for _, hdr := range want {
		if !strings.Contains(text, hdr) {
			t.Fatalf("delivered message missing %q:\n%s", hdr, text)
		}
	}
}
