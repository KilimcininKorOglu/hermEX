package webmailapi

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

// TestRecoverableListRecoverPurge exercises the dumpster API end to end: a message
// soft-deleted from Trash is listed, recovered back into the folder, then (after a
// second soft delete) purged for good. This is the webmail leg of the recover UI.
func TestRecoverableListRecoverPurge(t *testing.T) {
	trash := int64(mapi.PrivateFIDDeletedItems)
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open mailbox", err)
	raw := []byte("From: a@b.test\r\nSubject: kurtarilacak\r\n\r\nhi\r\n")
	info, err := st.AppendMessage(trash, raw, time.Now(), 0)
	mustNoErr(t, "append", err)
	mustNoErr(t, "soft delete", st.SoftDeleteMessage(trash, info.UID))
	mustClose(t, st)

	call := apiHarnessFor(t, dir)
	mid := int64(info.ID)

	// List the dumpster: 1 item carrying the message's object id and subject.
	rec := call(http.MethodGet, "/api/v1/mail/recoverable?folder=trash", "")
	wantStatus(t, "list", rec, http.StatusOK)
	wantContains(t, "dumpster listing", rec.Body.String(), fmt.Sprintf(`"id":"%d"`, mid))
	wantContains(t, "dumpster listing", rec.Body.String(), "kurtarilacak")

	// Recover it: back in the live Trash, out of the dumpster.
	wantStatus(t, "recover",
		call(http.MethodPost, "/api/v1/mail/recoverable/recover", fmt.Sprintf(`{"folder":"trash","id":"%d"}`, mid)), http.StatusOK)
	st2, err := objectstore.Open(dir)
	mustNoErr(t, "reopen mailbox", err)
	live, err := st2.ListMessages(trash)
	mustNoErr(t, "list messages", err)
	if len(live) != 1 {
		t.Fatalf("live trash messages after recover = %d, want 1", len(live))
	}
	wantEq(t, "dumpster items after recover", len(mustListDumpster(t, st2, trash)), 0)
	// Soft-delete the recovered copy again so it can be purged.
	mustNoErr(t, "soft-delete the recovered copy", st2.SoftDeleteMessage(trash, live[0].UID))
	mustClose(t, st2)

	// Purge it: gone for good.
	wantStatus(t, "purge",
		call(http.MethodPost, "/api/v1/mail/recoverable/purge", fmt.Sprintf(`{"folder":"trash","id":"%d"}`, mid)), http.StatusOK)
	st3, err := objectstore.Open(dir)
	mustNoErr(t, "reopen mailbox", err)
	defer mustClose(t, st3)
	wantEq(t, "dumpster items after purge", len(mustListDumpster(t, st3, trash)), 0)
	gone, err := st3.ListMessages(trash)
	mustNoErr(t, "list trash after purge", err)
	wantEq(t, "live trash messages after purge", len(gone), 0)
}

// TestRecoverableRefusesWhatIsNotInTheDumpster: purge and recover act only on
// a soft-deleted item. A live message's id, an unknown id and a malformed id
// are refused, and the live message is untouched.
func TestRecoverableRefusesWhatIsNotInTheDumpster(t *testing.T) {
	trash := int64(mapi.PrivateFIDDeletedItems)
	dir := freshMailbox(t)
	st := openMailbox(t, dir)
	info, err := st.AppendMessage(trash, []byte("From: a@b.test\r\nSubject: live\r\n\r\nhi\r\n"), time.Now(), 0)
	mustNoErr(t, "append", err)
	call := apiHarnessFor(t, dir)
	for _, path := range []string{"/api/v1/mail/recoverable/purge", "/api/v1/mail/recoverable/recover"} {
		for _, id := range []string{fmt.Sprint(info.ID), "999999", "abc"} {
			if rec := call(http.MethodPost, path, `{"folder":"trash","id":"`+id+`"}`); rec.Code == http.StatusOK {
				t.Errorf("%s of %s answered 200", path, id)
			}
		}
	}
	live, err := st.ListMessages(trash)
	mustNoErr(t, "list trash", err)
	wantEq(t, "live trash messages after the refused calls", len(live), 1)
}

// TestADamagedDumpsterIsAServerFault: when the store cannot be read, list,
// recover and purge answer 500 and record the cause, instead of a 404 that
// tells the user the item is gone.
func TestADamagedDumpsterIsAServerFault(t *testing.T) {
	trash := int64(mapi.PrivateFIDDeletedItems)
	dir := freshMailbox(t)
	st := openMailbox(t, dir)
	info, err := st.AppendMessage(trash, []byte("From: a@b.test\r\nSubject: s\r\n\r\nhi\r\n"), time.Now(), 0)
	mustNoErr(t, "append", err)
	mustNoErr(t, "soft delete", st.SoftDeleteMessage(trash, info.UID))
	db, err := sql.Open("sqlite", filepath.Join(dir, "objects.sqlite3"))
	mustNoErr(t, "open objects db", err)
	_, err = db.Exec(`DROP TABLE messages`)
	mustNoErr(t, "drop messages", err)
	mustNoErr(t, "close objects db", db.Close())

	call := apiHarnessFor(t, dir)
	body := fmt.Sprintf(`{"folder":"trash","id":"%d"}`, info.ID)
	for _, c := range []struct{ method, path, body, op string }{
		{http.MethodGet, "/api/v1/mail/recoverable?folder=trash", "", "recoverable-list"},
		{http.MethodPost, "/api/v1/mail/recoverable/recover", body, "recoverable-recover"},
		{http.MethodPost, "/api/v1/mail/recoverable/purge", body, "recoverable-purge"},
	} {
		sink := withSink(t)
		wantStatus(t, c.path, call(c.method, c.path, c.body), http.StatusInternalServerError)
		if _, ok := sink.find(c.op); !ok {
			t.Errorf("%s: the store failure left no %s record", c.path, c.op)
		}
	}
}

// mustListDumpster lists a folder's soft-deleted items.
func mustListDumpster(t *testing.T, st *objectstore.Store, folderID int64) []objectstore.SoftDeletedMessage {
	t.Helper()
	dump, err := st.ListSoftDeleted(folderID)
	mustNoErr(t, "list soft deleted", err)
	return dump
}

type fakeHoldAccounts struct {
	directory.StaticAccounts
	heldAddrs map[string]bool
	holdErr   error
}

func (f fakeHoldAccounts) IsMailboxUnderLitigationHold(addressOrUsername string, now time.Time) (bool, error) {
	if f.holdErr != nil {
		return false, f.holdErr
	}
	return f.heldAddrs[strings.ToLower(strings.TrimSpace(addressOrUsername))], nil
}

func (f fakeHoldAccounts) Resolve(addr string) (string, bool) {
	p, ok := f.StaticAccounts[strings.ToLower(strings.TrimSpace(addr))]
	return p.MailboxPath, ok
}

func (f fakeHoldAccounts) Reachable(addr string) (bool, error) {
	return true, nil
}

func (f fakeHoldAccounts) Zone(addr string) string { return "" }

func TestRecoverablePurgeUnderLitigationHoldMovesToPurgesLayer(t *testing.T) {
	trash := int64(mapi.PrivateFIDDeletedItems)
	dir := freshMailbox(t)
	st := openMailbox(t, dir)
	raw := []byte("From: a@b.test\r\nSubject: held evidence\r\n\r\nsecret evidence body\r\n")
	info, err := st.AppendMessage(trash, raw, time.Now(), 0)
	mustNoErr(t, "append", err)
	mustNoErr(t, "soft delete", st.SoftDeleteMessage(trash, info.UID))
	mustClose(t, st)

	accs := fakeHoldAccounts{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: dir}},
		heldAddrs:      map[string]bool{"alice@hermex.test": true},
	}
	secret := []byte("webmailapi-test-secret")
	srv := NewServer(accs, accs, nil, "mail.hermex.test", secret, "", false)
	call := func(method, target, body string) *httptest.ResponseRecorder {
		token := mustMintToken(t, secret, sessionClaims{
			Email: "alice@hermex.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix(),
		})
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Held user purges: receives 200 OK, vanishes from dumpster, preserved in Purges layer (is_deleted=2).
	wantStatus(t, "purge under hold",
		call(http.MethodPost, "/api/v1/mail/recoverable/purge", fmt.Sprintf(`{"folder":"trash","id":"%d"}`, info.ID)), http.StatusOK)

	stAfter, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "reopen", err)
	defer mustClose(t, stAfter)
	wantEq(t, "user-visible dumpster empty", len(mustListDumpster(t, stAfter, trash)), 0)
	heldItems, err := stAfter.ListHeldItems(50)
	mustNoErr(t, "list held items", err)
	if len(heldItems) != 1 || heldItems[0].State != objectstore.DeletedStatePurgedHeld {
		t.Fatalf("held items = %+v, want 1 item in DeletedStatePurgedHeld", heldItems)
	}
	exported, err := stAfter.ExportHeldItem(info.ID)
	mustNoErr(t, "export held item", err)
	wantContains(t, "exported body", string(exported), "secret evidence body")
}

func TestRecallUnderLitigationHoldSoftDeletesUnreadCopy(t *testing.T) {
	senderDir := freshMailbox(t)
	heldRcptDir := freshMailbox(t)
	freeRcptDir := freshMailbox(t)

	// Seed Sent Items copy for alice@hermex.test and matching unread Inbox copies for bob@ (held) & carol@ (free).
	sentSt := openMailbox(t, senderDir)
	msgRaw := []byte("From: alice@hermex.test\r\nTo: bob@hermex.test, carol@hermex.test\r\n" +
		"Message-ID: <recall-hold-1@hermex.test>\r\nSubject: Recall Subject\r\n\r\nbody\r\n")
	sentInfo, err := sentSt.AppendMessage(int64(mapi.PrivateFIDSentItems), msgRaw, time.Now(), 0)
	mustNoErr(t, "append sent", err)
	mustClose(t, sentSt)

	bobSt := openMailbox(t, heldRcptDir)
	bobInfo, err := bobSt.AppendMessage(int64(mapi.PrivateFIDInbox), msgRaw, time.Now(), 0)
	mustNoErr(t, "append bob", err)
	mustClose(t, bobSt)

	carolSt := openMailbox(t, freeRcptDir)
	carolInfo, err := carolSt.AppendMessage(int64(mapi.PrivateFIDInbox), msgRaw, time.Now(), 0)
	mustNoErr(t, "append carol", err)
	mustClose(t, carolSt)

	accs := fakeHoldAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@hermex.test": {MailboxPath: senderDir},
			"bob@hermex.test":   {MailboxPath: heldRcptDir},
			"carol@hermex.test": {MailboxPath: freeRcptDir},
		},
		heldAddrs: map[string]bool{"bob@hermex.test": true},
	}
	secret := []byte("webmailapi-test-secret")
	srv := NewServer(accs, accs, nil, "mail.hermex.test", secret, "", false)

	token := mustMintToken(t, secret, sessionClaims{
		Email: "alice@hermex.test", Mailbox: senderDir, Exp: time.Now().Add(time.Hour).Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/mail/recall?id=sent:%d", sentInfo.UID), nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	wantStatus(t, "recall", rec, http.StatusOK)

	var resp struct {
		Results []recallResult `json:"results"`
	}
	mustNoErr(t, "decode recall response", json.Unmarshal(rec.Body.Bytes(), &resp))
	if len(resp.Results) != 2 {
		t.Fatalf("recall results = %+v, want 2", resp.Results)
	}

	// Held bob@: unread copy vanished from live Inbox, yet preserved in soft-deleted dumpster (is_deleted=1).
	bobAfter, err := objectstore.OpenExisting(heldRcptDir)
	mustNoErr(t, "open bob after", err)
	defer mustClose(t, bobAfter)
	bobLive, err := bobAfter.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "bob live", err)
	wantEq(t, "bob live after recall", len(bobLive), 0)
	bobDump := mustListDumpster(t, bobAfter, int64(mapi.PrivateFIDInbox))
	if len(bobDump) != 1 || bobDump[0].MessageID != bobInfo.ID {
		t.Fatalf("bob dumpster = %+v, want message %d preserved", bobDump, bobInfo.ID)
	}

	// Unheld carol@: hard deleted cleanly.
	carolAfter, err := objectstore.OpenExisting(freeRcptDir)
	mustNoErr(t, "open carol after", err)
	defer mustClose(t, carolAfter)
	carolHeld, err := carolAfter.ListHeldItems(10)
	mustNoErr(t, "carol held items", err)
	wantEq(t, fmt.Sprintf("carol hard deleted (%d)", carolInfo.ID), len(carolHeld), 0)
}
