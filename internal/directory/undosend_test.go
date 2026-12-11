package directory

import (
	"errors"
	"testing"
	"time"
)

func TestUndoSendQueueLifecycleEncryptionAndFencing(t *testing.T) {
	d, db := freshDirectory(t)
	defer cleanTables(t, db)
	d.SetKeySecret([]byte("test-cluster-keywrap-secret-32b!!"))

	bad := UndoSendRecord{ID: "", UserEmail: "alice@ex.test", MailboxPath: "/tmp/m", RawBody: []byte("hi")}
	if err := d.EnqueueUndoSend(bad, 5); err == nil {
		t.Fatal("expected error on empty undo id")
	}

	nowMS := time.Now().UnixMilli()
	rec1 := UndoSendRecord{
		ID: "undo-1", UserEmail: "Alice@Ex.Test", MailboxPath: "/var/mail/alice", NodeID: 0,
		Kind: "mail", RecipientsJSON: `["bob@ex.test"]`,
		RawBody: []byte("Subject: One\r\n\r\nSecretBody"), DraftRaw: []byte("Subject: One\r\n\r\nDraftBody"),
		DraftID: "drafts:10", DLPOptsJSON: `{}`, DeliverAfterMS: nowMS + 5000,
	}
	mustNoErr(t, "enqueue 1", d.EnqueueUndoSend(rec1, 2))

	// Stored ciphertext must not expose plaintext body.
	var storedRaw []byte
	mustNoErr(t, "inspect raw_body_enc", db.QueryRow(`SELECT raw_body_enc FROM undo_send_queue WHERE id = 'undo-1'`).Scan(&storedRaw))
	if string(storedRaw) == string(rec1.RawBody) {
		t.Fatal("expected encrypted raw_body_enc, got plaintext")
	}

	rec2 := rec1
	rec2.ID = "undo-2"
	rec2.DeliverAfterMS = nowMS - 10
	mustNoErr(t, "enqueue 2", d.EnqueueUndoSend(rec2, 2))

	rec3 := rec1
	rec3.ID = "undo-3"
	if err := d.EnqueueUndoSend(rec3, 2); !errors.Is(err, ErrUndoSendLimitReached) {
		t.Fatalf("expected ErrUndoSendLimitReached, got %v", err)
	}

	pending, err := d.ListPendingUndoSends("alice@ex.test")
	mustNoErr(t, "list pending", err)
	wantEq(t, "pending count", len(pending), 2)

	// Cross-user cancel refused.
	if _, found, cErr := d.CancelUndoSend("undo-1", "eve@ex.test"); cErr != nil || found {
		t.Fatalf("expected cross-user cancel false/nil, got (%v, %v)", found, cErr)
	}

	// Owner cancel succeeds and returns decrypted draft payload.
	canceled, found, err := d.CancelUndoSend("undo-1", "alice@ex.test")
	mustNoErr(t, "owner cancel", err)
	wantEq(t, "canceled found", found, true)
	wantEq(t, "canceled draft body", string(canceled.DraftRaw), "Subject: One\r\n\r\nDraftBody")

	// Duplicate cancel refused.
	if _, again, aErr := d.CancelUndoSend("undo-1", "alice@ex.test"); aErr != nil || again {
		t.Fatalf("expected duplicate cancel false, got (%v, %v)", again, aErr)
	}

	// Due claim picks up rec2 only, not canceled rec1.
	claimed, err := d.ClaimDueUndoSends(nowMS, "webmail-pod-1", 10)
	mustNoErr(t, "claim due", err)
	wantEq(t, "claimed due len", len(claimed), 1)
	wantEq(t, "claimed id", claimed[0].ID, "undo-2")
	wantEq(t, "unwrapped raw body", string(claimed[0].RawBody), "Subject: One\r\n\r\nSecretBody")

	// Concurrent worker gets nothing once leased.
	claimed2, err := d.ClaimDueUndoSends(nowMS, "webmail-pod-2", 10)
	mustNoErr(t, "second worker claim", err)
	wantEq(t, "second worker len", len(claimed2), 0)

	// SendNow on future item works when pending.
	rec4 := rec1
	rec4.ID = "undo-4"
	rec4.DeliverAfterMS = nowMS + 60000
	mustNoErr(t, "enqueue 4", d.EnqueueUndoSend(rec4, 5))
	nowRec, nowOK, err := d.ClaimUndoSendNow("undo-4", "alice@ex.test", "webmail-pod-0")
	mustNoErr(t, "claim send now", err)
	wantEq(t, "send now found", nowOK, true)
	wantEq(t, "send now id", nowRec.ID, "undo-4")

	mustNoErr(t, "complete undo-2", d.CompleteUndoSend("undo-2", UndoSendStatusSent, ""))
	cnt, err := d.CountPendingUndoSends()
	mustNoErr(t, "count pending", err)
	wantEq(t, "pending count after claims", cnt, 0)

	pruned, err := d.PruneOldUndoSends(time.Now().Unix() + 10)
	mustNoErr(t, "prune", err)
	wantEq(t, "pruned count", pruned, int64(2))
}
