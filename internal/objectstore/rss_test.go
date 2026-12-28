package objectstore

import (
	"errors"
	"testing"
	"time"

	"hermex/internal/mapi"
)

func TestRSSFolderReadOnlyAndPrune(t *testing.T) {
	st := openRSSTestStore(t)
	now := time.Now().UTC().Unix()
	feed, err := st.CreateRSSFeed("Security Advisories", "https://sec.example/rss.xml", 3600, now)
	if err != nil {
		t.Fatalf("CreateRSSFeed: %v", err)
	}
	assertRSSFolderGuards(t, st, feed.FolderID)
	assertRSSPruneAndDelete(t, st, feed, now)
}

func openRSSTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	})
	return st
}

func assertRSSFolderGuards(t *testing.T, st *Store, feedFolderID int64) {
	t.Helper()
	rootID, err := st.EnsureRSSRootFolder()
	if err != nil {
		t.Fatalf("EnsureRSSRootFolder: %v", err)
	}
	if err := st.DeleteFolder(rootID); !errors.Is(err, ErrReadOnlyFolder) {
		t.Fatalf("DeleteFolder(root) = %v, want ErrReadOnlyFolder", err)
	}
	if _, err := st.AppendMessage(feedFolderID, []byte("From: a@b.test\r\nSubject: x\r\n\r\nhi"), time.Now(), 0); !errors.Is(err, ErrReadOnlyFolder) {
		t.Fatalf("AppendMessage(rss) = %v, want ErrReadOnlyFolder", err)
	}
	inbox := int64(mapi.PrivateFIDInbox)
	inboxInfo, err := st.AppendMessage(inbox, []byte("From: a@b.test\r\nSubject: m\r\n\r\nhi"), time.Now(), 0)
	if err != nil {
		t.Fatalf("AppendMessage(inbox): %v", err)
	}
	if _, err := st.MoveMessage(inbox, inboxInfo.UID, feedFolderID); !errors.Is(err, ErrReadOnlyFolder) {
		t.Fatalf("MoveMessage into rss = %v, want ErrReadOnlyFolder", err)
	}
	if _, err := st.CopyMessage(inbox, inboxInfo.UID, feedFolderID); !errors.Is(err, ErrReadOnlyFolder) {
		t.Fatalf("CopyMessage into rss = %v, want ErrReadOnlyFolder", err)
	}
}

func assertRSSPruneAndDelete(t *testing.T, st *Store, feed RSSFeed, now int64) {
	t.Helper()
	for i, key := range []string{"k1", "k2", "k3"} {
		when := time.Unix(now+int64(i*60), 0).UTC()
		info, aErr := st.AppendRSSMessage(feed.FolderID, []byte("From: r@feeds.invalid\r\nSubject: Item "+key+"\r\n\r\nbody"), when)
		if aErr != nil {
			t.Fatalf("AppendRSSMessage %s: %v", key, aErr)
		}
		if rErr := st.RecordRSSFeedItem(feed.ID, key, info.ID, when.Unix()); rErr != nil {
			t.Fatalf("RecordRSSFeedItem %s: %v", key, rErr)
		}
	}
	if err := st.PruneRSSFeedItems(feed.ID, feed.FolderID, 2); err != nil {
		t.Fatalf("PruneRSSFeedItems: %v", err)
	}
	msgs, err := st.ListMessages(feed.FolderID)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("after prune len=%d err=%v, want 2", len(msgs), err)
	}
	deleted, err := st.DeleteRSSFeed(feed.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteRSSFeed = (%v, %v)", deleted, err)
	}
}
