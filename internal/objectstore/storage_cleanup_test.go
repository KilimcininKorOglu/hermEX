package objectstore

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func buildCleanupMailWithAtt(subject, from, filename, payload string) []byte {
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	return []byte("From: " + from + "\r\n" +
		"To: alice@example.test\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"CLEANBND\"\r\n\r\n" +
		"--CLEANBND\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBody text\r\n" +
		"--CLEANBND\r\nContent-Type: application/pdf\r\n" +
		"Content-Disposition: attachment; filename=\"" + filename + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n--CLEANBND--\r\n")
}

func TestStorageCleanupOverviewListsAndStrip(t *testing.T) {
	s := openSeededStore(t)
	mustNoErr(t, "SetQuota", s.SetQuota(QuotaLimits{StorageKB: 512, ReceiveKB: 1024}))

	oldTime := time.Now().Add(-200 * 24 * time.Hour).UTC()
	midTime := time.Now().Add(-30 * 24 * time.Hour).UTC()
	rawOld := buildCleanupMailWithAtt("Quarterly Budget", "boss@example.test", "budget.pdf", strings.Repeat("B", 24*1024))
	rawReply := buildCleanupMailWithAtt("Re: Quarterly Budget", "cfo@example.test", "rev2.pdf", strings.Repeat("R", 8*1024))
	rawNew := buildCleanupMailWithAtt("Recent Video", "peer@example.test", "clip.bin", strings.Repeat("V", 40*1024))
	rawTrash := buildCleanupMailWithAtt("Old Junk", "x@example.test", "old.dat", strings.Repeat("T", 4*1024))

	mOld := mustAppendMessage(t, s, mapi.PrivateFIDInbox, rawOld, oldTime, 0)
	mustAppendMessage(t, s, mapi.PrivateFIDInbox, rawReply, oldTime.Add(time.Hour), 0)
	mNew := mustAppendMessage(t, s, mapi.PrivateFIDInbox, rawNew, midTime, 0)
	mustAppendMessage(t, s, mapi.PrivateFIDDeletedItems, rawTrash, oldTime, 0)

	// Mark mNew as S/MIME-protected so StripAttachment must refuse.
	mustNoErr(t, "Set SmimeOriginal", s.SetMessageProperties(mNew.ID, mapi.PropertyValues{
		{Tag: mapi.PrSmimeOriginal, Value: []byte("signed-payload")},
	}))

	assertCleanupLists(t, s, mNew.ID)
	assertStripAttachmentBehavior(t, s, mOld.UID, mNew.UID)
}

func assertCleanupLists(t *testing.T, s *Store, smimeMsgID int64) {
	t.Helper()
	ov, err := s.StorageCleanupOverview()
	mustNoErr(t, "StorageCleanupOverview", err)
	wantEq(t, "effective limit", ov.EffectiveLimitBytes, int64(512*1024))
	wantEq(t, "total messages", ov.TotalMessages, int64(4))
	wantEq(t, "trash messages", ov.TrashMessages, int64(1))

	largest, err := s.ListLargestMessages(0, 0, 10)
	mustNoErr(t, "ListLargestMessages", err)
	if len(largest) != 4 || largest[0].MessageID != smimeMsgID || !largest[0].HasSmime {
		t.Fatalf("unexpected largest messages: %+v", largest)
	}
	atts, err := s.ListLargestAttachments(0, 1024, 10)
	mustNoErr(t, "ListLargestAttachments", err)
	if len(atts) < 3 || atts[0].Filename != "clip.bin" || atts[0].Strippable {
		t.Fatalf("unexpected largest attachments: %+v", atts)
	}
	convs, err := s.ListOldestConversations(0, 90, "oldest", 10)
	mustNoErr(t, "ListOldestConversations", err)
	if len(convs) != 1 || convs[0].MessageCount != 2 || convs[0].Subject != "Quarterly Budget" {
		t.Fatalf("unexpected oldest conversations: %+v", convs)
	}
}

func assertStripAttachmentBehavior(t *testing.T, s *Store, normalUID, smimeUID uint32) {
	t.Helper()
	if _, sErr := s.StripAttachment(int64(mapi.PrivateFIDInbox), smimeUID, 0); !errors.Is(sErr, ErrSmimeProtectedAttachment) {
		t.Fatalf("S/MIME strip err = %v, want ErrSmimeProtectedAttachment", sErr)
	}
	beforeSize, err := s.MailboxSize()
	mustNoErr(t, "MailboxSize before strip", err)
	reclaimed, err := s.StripAttachment(int64(mapi.PrivateFIDInbox), normalUID, 0)
	mustNoErr(t, "StripAttachment normal", err)
	if reclaimed <= 0 {
		t.Fatalf("reclaimed bytes = %d, want > 0", reclaimed)
	}
	afterSize, err := s.MailboxSize()
	mustNoErr(t, "MailboxSize after strip", err)
	if afterSize >= beforeSize {
		t.Fatalf("mailbox size did not shrink: before=%d after=%d", beforeSize, afterSize)
	}
}
