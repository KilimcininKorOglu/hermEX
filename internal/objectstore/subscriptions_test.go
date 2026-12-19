package objectstore

import (
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestSubscriptionHeaderScanAndLimit(t *testing.T) {
	st := openSieveTestStore(t)
	now := time.Unix(1700000000, 0).UTC()

	rawSub1 := "From: news@alpha.example\r\nSubject: Issue 1\r\nList-Unsubscribe: <https://alpha.example/u1>\r\n\r\nbody\r\n"
	rawSub2 := "From: digest@beta.example\r\nSubject: Issue 2\r\nList-Unsubscribe: <mailto:off@beta.example>\r\n\r\nbody\r\n"
	rawPlain := "From: friend@example.org\r\nSubject: Lunch\r\n\r\nhello\r\n"

	mustAppendSubMsg(t, st, mapi.PrivateFIDInbox, rawSub1, now.Add(time.Minute))
	mustAppendSubMsg(t, st, mapi.PrivateFIDInbox, rawPlain, now.Add(2*time.Minute))
	mustAppendSubMsg(t, st, mapi.PrivateFIDArchive, rawSub2, now.Add(3*time.Minute))

	got, err := st.ScanSubscriptionHeaders([]int64{mapi.PrivateFIDInbox, mapi.PrivateFIDArchive}, 100)
	if err != nil {
		t.Fatalf("ScanSubscriptionHeaders: %v", err)
	}
	if len(got) != 2 || got[0].Subject != "Issue 2" || got[1].Subject != "Issue 1" {
		t.Fatalf("unexpected scan result: %+v", got)
	}
	assertLimitedScan(t, st)
}

func mustAppendSubMsg(t *testing.T, st *Store, fid int64, raw string, when time.Time) {
	t.Helper()
	if _, err := st.AppendMessage(fid, []byte(raw), when, 0); err != nil {
		t.Fatalf("append message: %v", err)
	}
}

func assertLimitedScan(t *testing.T, st *Store) {
	t.Helper()
	limited, err := st.ScanSubscriptionHeaders([]int64{mapi.PrivateFIDInbox, mapi.PrivateFIDArchive}, 1)
	if err != nil {
		t.Fatalf("ScanSubscriptionHeaders limited: %v", err)
	}
	if len(limited) != 1 || limited[0].Subject != "Issue 2" {
		t.Fatalf("limited scan = %+v, want Issue 2 only", limited)
	}
}

func TestSubscriptionActionsCRUD(t *testing.T) {
	st := openSieveTestStore(t)
	rec := SubscriptionActionRecord{
		SubKey:         "list:weekly.example",
		SenderEmail:    "news@weekly.example",
		ListID:         "weekly.example",
		Status:         "unsubscribed",
		Method:         "one_click",
		Target:         "https://weekly.example/u",
		UnsubscribedAt: 1700001234,
	}
	if err := st.UpsertSubscriptionAction(rec); err != nil {
		t.Fatalf("UpsertSubscriptionAction: %v", err)
	}
	all, err := st.ListSubscriptionActions()
	if err != nil {
		t.Fatalf("ListSubscriptionActions: %v", err)
	}
	got, ok := all[rec.SubKey]
	if !ok || got.Status != "unsubscribed" || got.Method != "one_click" {
		t.Fatalf("unexpected action record: ok=%v got=%+v", ok, got)
	}
	if err := st.DeleteSubscriptionAction(rec.SubKey); err != nil {
		t.Fatalf("DeleteSubscriptionAction: %v", err)
	}
	after, err := st.ListSubscriptionActions()
	if err != nil {
		t.Fatalf("ListSubscriptionActions after delete: %v", err)
	}
	if len(after) != 0 {
		t.Fatalf("expected empty actions after delete, got %+v", after)
	}
}
