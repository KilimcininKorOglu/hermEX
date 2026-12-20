package objectstore

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func seedAnalyticsAttachment(t *testing.T, st *Store, msgID int64, name, mime string, data []byte) {
	t.Helper()
	if _, _, err := st.CreateAttachment(msgID, mapi.PropertyValues{
		{Tag: mapi.PrAttachLongFilename, Value: name},
		{Tag: mapi.PrAttachMimeTag, Value: mime},
		{Tag: mapi.PrAttachDataBin, Value: data},
	}); err != nil {
		t.Fatalf("CreateAttachment %s: %v", name, err)
	}
}

func TestStoreStorageAnalytics(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mbox")
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := st.SetQuota(QuotaLimits{StorageKB: 512}); err != nil {
		t.Fatalf("SetQuota: %v", err)
	}
	when := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	raw := []byte("From: a@x.test\r\nTo: b@x.test\r\nSubject: report\r\n\r\nhello")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, when, 0)
	if err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	seedAnalyticsAttachment(t, st, info.ID, "invoice.pdf", "application/pdf", bytes.Repeat([]byte("P"), 4096))
	seedAnalyticsAttachment(t, st, info.ID, "archive.zip", "application/zip", bytes.Repeat([]byte("Z"), 1024))

	got, err := st.StorageAnalytics()
	if err != nil {
		t.Fatalf("StorageAnalytics: %v", err)
	}
	assertStorageAnalyticsResult(t, got)
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func assertStorageAnalyticsResult(t *testing.T, got StoreStorageAnalytics) {
	t.Helper()
	if got.QuotaBytes != 512*1024 || got.MessageCount != 1 || got.AttachmentCount != 2 {
		t.Fatalf("unexpected analytics summary: %+v", got)
	}
	if len(got.AttachmentTypes) != 2 || got.AttachmentTypes[0].FileType != "pdf" || got.AttachmentTypes[0].TotalBytes != 4096 {
		t.Fatalf("unexpected attachment breakdown: %+v", got.AttachmentTypes)
	}
}
