package objectstore

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/oxcmail"
)

func TestItemRevisionsOptimisticLockAndAppendOnlyRestore(t *testing.T) {
	defer RegisterItemVersionResolver(nil)
	RegisterItemVersionResolver(func(string) ItemVersionPolicy {
		return ItemVersionPolicy{
			Enabled:             true,
			IncludePersonal:     true,
			MaxRevisionsPerItem: 10,
			RetentionDays:       90,
		}
	})
	st, err := Open(filepath.Join(t.TempDir(), "mb"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	}()
	msgID, cn0 := seedVersionedContact(t, st)
	cn1 := editVersionedContact(t, st, msgID, cn0, "555-0101", "alice@acme.test")
	assertStaleWriteRejected(t, st, msgID, cn0, cn1)
	revs, err := st.ListItemRevisions(msgID, 10)
	if err != nil || len(revs) != 2 {
		t.Fatalf("expected 2 revisions (baseline + edit), got %d err=%v", len(revs), err)
	}
	baselineRev := revs[1]
	if baselineRev.Source != "baseline" {
		t.Fatalf("expected baseline source, got %q", baselineRev.Source)
	}
	assertAppendOnlyRestore(t, st, msgID, baselineRev.RevisionID, cn1)
	assertCrossMessageRevisionRejected(t, st, msgID, baselineRev.RevisionID)
	assertPruneKeepsLatest(t, st, msgID)
}

func seedVersionedContact(t *testing.T, st *Store) (int64, uint64) {
	t.Helper()
	props := mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Ada Lovelace"},
		{Tag: mapi.PrBusinessTelephoneNumber, Value: "555-0100"},
	}
	id, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: props})
	if err != nil {
		t.Fatalf("create contact: %v", err)
	}
	cn, err := st.MessageChangeNumber(id)
	if err != nil {
		t.Fatalf("cn: %v", err)
	}
	return id, cn
}

func editVersionedContact(t *testing.T, st *Store, msgID int64, expectedCN uint64, phone, actor string) uint64 {
	t.Helper()
	cn, err := st.ModifyMessagePropertiesIfMatchWithRevision(
		msgID, expectedCN, true,
		RevisionMeta{Actor: actor, Source: "webmail"},
		mapi.PropertyValues{{Tag: mapi.PrBusinessTelephoneNumber, Value: phone}},
	)
	if err != nil {
		t.Fatalf("modify contact: %v", err)
	}
	if cn == expectedCN {
		t.Fatalf("change_number did not advance: %d", cn)
	}
	return cn
}

func assertStaleWriteRejected(t *testing.T, st *Store, msgID int64, staleCN, currentCN uint64) {
	t.Helper()
	_, err := st.ModifyMessagePropertiesIfMatchWithRevision(
		msgID, staleCN, true,
		RevisionMeta{Actor: "bob@acme.test", Source: "webmail"},
		mapi.PropertyValues{{Tag: mapi.PrBusinessTelephoneNumber, Value: "999-9999"}},
	)
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
	var vce *VersionConflictError
	if !errors.As(err, &vce) || vce.CurrentCN != currentCN {
		t.Fatalf("unexpected conflict error: %+v want currentCN=%d", err, currentCN)
	}
	pv, gErr := st.GetMessageProperties(msgID, mapi.PrBusinessTelephoneNumber)
	if gErr != nil {
		t.Fatalf("get prop: %v", gErr)
	}
	got, ok := pv.Get(mapi.PrBusinessTelephoneNumber)
	if !ok || got != "555-0101" {
		t.Fatalf("stale write mutated store: got %v (ok=%v) want 555-0101", got, ok)
	}
}

func assertAppendOnlyRestore(t *testing.T, st *Store, msgID, baselineRevID int64, currentCN uint64) {
	t.Helper()
	restoredCN, err := st.RestoreItemRevision(msgID, baselineRevID, currentCN, true, "charlie@acme.test")
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restoredCN == currentCN {
		t.Fatalf("restore did not advance change_number")
	}
	pv, err := st.GetMessageProperties(msgID, mapi.PrBusinessTelephoneNumber)
	if err != nil {
		t.Fatalf("get restored prop: %v", err)
	}
	got, ok := pv.Get(mapi.PrBusinessTelephoneNumber)
	if !ok || got != "555-0100" {
		t.Fatalf("restored phone = %v (ok=%v), want 555-0100", got, ok)
	}
	revs, err := st.ListItemRevisions(msgID, 10)
	if err != nil || len(revs) != 3 {
		t.Fatalf("append-only restore must keep 3 revisions, got %d err=%v", len(revs), err)
	}
	if revs[0].Source != "restore" || !strings.Contains(revs[0].Summary, "v1") {
		t.Fatalf("unexpected restore revision metadata: %+v", revs[0])
	}
}

func assertCrossMessageRevisionRejected(t *testing.T, st *Store, origMsgID, revID int64) {
	t.Helper()
	otherID, err := st.CreateMessage(int64(mapi.PrivateFIDContacts), &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Contact"},
		{Tag: mapi.PrDisplayName, Value: "Other"},
	}})
	if err != nil || otherID == origMsgID {
		t.Fatalf("create other: %d %v", otherID, err)
	}
	if _, err := st.GetItemRevision(otherID, revID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-message revision read must return ErrNotFound, got %v", err)
	}
	if _, err := st.RestoreItemRevision(otherID, revID, 0, false, "evil@acme.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-message revision restore must return ErrNotFound, got %v", err)
	}
}

func assertPruneKeepsLatest(t *testing.T, st *Store, msgID int64) {
	t.Helper()
	pruned, err := st.PruneItemRevisions(1, 0, time.Now())
	if err != nil || pruned != 2 {
		t.Fatalf("pruned = %d err=%v, want 2", pruned, err)
	}
	revs, err := st.ListItemRevisions(msgID, 10)
	if err != nil || len(revs) != 1 || revs[0].RevisionNum != 3 {
		t.Fatalf("expected latest revision v3 preserved, got %+v err=%v", revs, err)
	}
}
