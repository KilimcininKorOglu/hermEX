package objectstore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestLitigationHoldPurgesLayerAndExport(t *testing.T) {
	s := openSeededStore(t)

	attachPayload := strings.Repeat("CONFIDENTIAL_EVIDENCE_BYTES_", 256)
	raw := buildMultipartEvidenceEmail(attachPayload)
	info := mustAppendMessage(t, s, mapi.PrivateFIDInbox, raw, time.Unix(1700000000, 0), 0)

	initialQuota, err := s.MailboxSize()
	mustNoErr(t, "initial quota", err)
	if initialQuota <= 0 {
		t.Fatalf("expected positive initial quota, got %d", initialQuota)
	}

	// Verify Purges-layer transitions fail on a live (is_deleted=0) or missing message.
	if err := s.PurgeToHold(mapi.PrivateFIDInbox, info.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PurgeToHold on live item = %v, want ErrNotFound", err)
	}
	if _, err := s.ExportHeldItem(info.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExportHeldItem on live item = %v, want ErrNotFound", err)
	}

	// Soft delete moves to Recoverable Items (is_deleted=1).
	mustNoErr(t, "soft delete", s.SoftDeleteMessage(mapi.PrivateFIDInbox, info.UID))

	// Wrong folder cannot PurgeToHold.
	if err := s.PurgeToHold(mapi.PrivateFIDDeletedItems, info.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PurgeToHold wrong folder = %v, want ErrNotFound", err)
	}

	// Move to Purges layer (is_deleted=2) as happens when held user purges Recoverable Items.
	mustNoErr(t, "purge to hold", s.PurgeToHold(mapi.PrivateFIDInbox, info.ID))

	// Purged-held item disappears from live view, user quota, and Recoverable Items dumpster.
	wantEq(t, "live messages", len(mustListMessages(t, s, mapi.PrivateFIDInbox)), 0)
	wantEq(t, "folder soft-deleted", len(mustListSoftDeleted(t, s)), 0)
	allSoft, err := s.ListAllSoftDeleted()
	mustNoErr(t, "list all soft deleted", err)
	wantEq(t, "all soft deleted", len(allSoft), 0)

	afterQuota, err := s.MailboxSize()
	mustNoErr(t, "quota after purge to hold", err)
	wantEq(t, "quota zero after purge to hold", afterQuota, int64(0))

	// Auto-purge sweep never removes is_deleted=2 items even far in the future.
	swept, err := s.PurgeSoftDeletedOlderThan(time.Now().Add(3650 * 24 * time.Hour))
	mustNoErr(t, "sweep older than future", err)
	wantEq(t, "swept count", swept, 0)

	// Content sweep keeps referenced cid/ blobs attached to the is_deleted=2 item.
	removedBlobs, err := s.SweepOrphanContent()
	mustNoErr(t, "sweep orphan content", err)
	wantEq(t, "removed blobs", removedBlobs, 0)

	// eDiscovery listing & export surface the held item intact with body & attachment.
	held, err := s.ListHeldItems(100)
	mustNoErr(t, "list held items", err)
	if len(held) != 1 {
		t.Fatalf("held items len = %d, want 1", len(held))
	}
	wantEq(t, "held id", held[0].MessageID, info.ID)
	wantEq(t, "held folder", held[0].FolderID, int64(mapi.PrivateFIDInbox))
	wantEq(t, "held state", held[0].State, DeletedStatePurgedHeld)
	wantEq(t, "held subject", held[0].Subject, "Evidence Subject")

	exported, err := s.ExportHeldItem(info.ID)
	mustNoErr(t, "export held item", err)
	if !bytes.Contains(exported, []byte("Subject: Evidence Subject")) {
		t.Errorf("exported EML missing subject")
	}
	b64Prefix := base64.StdEncoding.EncodeToString([]byte(attachPayload))[:24]
	if !bytes.Contains(exported, []byte(b64Prefix)) && !bytes.Contains(exported, []byte("CONFIDENTIAL_EVIDENCE_BYTES")) {
		t.Errorf("exported EML missing attachment payload")
	}

	if _, err := s.ExportHeldItem(999999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExportHeldItem missing = %v, want ErrNotFound", err)
	}
}

func TestDeleteRuleMessageSoftDeletesFromTrash(t *testing.T) {
	s := openSeededStore(t)
	trash := int64(mapi.PrivateFIDDeletedItems)
	raw := []byte("From: sender@example.test\r\nTo: target@example.test\r\nSubject: Rule trash delete\r\n\r\nhello\r\n")
	info := mustAppendMessage(t, s, trash, raw, time.Unix(1700000100, 0), 0)

	mustNoErr(t, "deleteRuleMessage in trash", s.deleteRuleMessage(trash, info.UID))

	// Message left Trash live list cleanly, yet remains preserved in Recoverable Items (is_deleted=1).
	wantEq(t, "live trash count", len(mustListMessages(t, s, trash)), 0)
	dump, err := s.ListSoftDeleted(trash)
	mustNoErr(t, "list soft deleted trash", err)
	if len(dump) != 1 || dump[0].MessageID != info.ID {
		t.Fatalf("trash dumpster = %+v, want message %d", dump, info.ID)
	}
}

func buildMultipartEvidenceEmail(attachPayload string) []byte {
	b64 := base64.StdEncoding.EncodeToString([]byte(attachPayload))
	boundary := "BOUNDARY-HOLD-EVIDENCE"
	return []byte("From: witness@example.test\r\n" +
		"To: custodian@example.test\r\n" +
		"Subject: Evidence Subject\r\n" +
		"Date: Wed, 15 Nov 2023 10:13:20 +0000\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n" +
		"Primary body text for retention.\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"evidence.bin\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		b64 + "\r\n" +
		"--" + boundary + "--\r\n")
}
