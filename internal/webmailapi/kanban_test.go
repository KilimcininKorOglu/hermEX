package webmailapi

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type kanbanTestAuth struct {
	directory.StaticAccounts
	policy directory.KanbanSettings
}

func (a *kanbanTestAuth) GetKanbanSettings() (directory.KanbanSettings, bool, error) {
	return a.policy, true, nil
}

func newKanbanTestServer(t *testing.T, dir string, policy directory.KanbanSettings) (*Server, func(string, string, string, bool) *httptest.ResponseRecorder) {
	t.Helper()
	auth := &kanbanTestAuth{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: dir}},
		policy:         policy,
	}
	secret := []byte("kanban-webmail-test-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)
	tok := mustMintToken(t, secret, sessionClaims{
		Email:   "alice@hermex.test",
		Mailbox: dir,
		Exp:     time.Now().Add(time.Hour).Unix(),
	})
	do := func(method, path, body string, authed bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if authed {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	return srv, do
}

func seedKanbanMailbox(t *testing.T) (string, uint32, int64, int64) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open", err)
	raw := []byte("From: bob@example.test\r\nTo: alice@hermex.test\r\nSubject: Proposal\r\nDate: Mon, 01 Dec 2025 10:00:00 +0000\r\n\r\nreview please")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now().UTC(), 0)
	mustNoErr(t, "append inbox", err)
	mustNoErr(t, "seed category", st.SetCategories(info.ID, []string{"Client"}))
	feed, err := st.CreateRSSFeed("News", "https://news.example/rss.xml", 3600, time.Now().Unix())
	mustNoErr(t, "create rss", err)
	rssInfo, err := st.AppendRSSMessage(feed.FolderID, raw, time.Now().UTC())
	mustNoErr(t, "append rss", err)
	mustNoErr(t, "close", st.Close())
	return dir, info.UID, info.ID, int64(rssInfo.UID)
}

func TestKanbanAuthDisabledAndBoardSync(t *testing.T) {
	dir, uid, msgID, rssUID := seedKanbanMailbox(t)
	disabled := directory.DefaultKanbanSettings()
	disabled.Enabled = false
	srv, doOff := newKanbanTestServer(t, dir, disabled)
	if srv == nil {
		t.Fatal("expected server")
	}
	wantStatus(t, "unauth board", doOff(http.MethodGet, "/api/v1/kanban/board", "", false), http.StatusUnauthorized)
	wantStatus(t, "disabled board", doOff(http.MethodGet, "/api/v1/kanban/board", "", true), http.StatusForbidden)

	srv2, do := newKanbanTestServer(t, dir, directory.DefaultKanbanSettings())
	if srv2 == nil {
		t.Fatal("expected server")
	}
	id := "inbox:" + strconv.FormatUint(uint64(uid), 10)
	wantStatus(t, "invalid column", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+id+`","column":"bogus"}`, true), http.StatusBadRequest)
	assertRSSMoveRefused(t, dir, do, rssUID)
	assertKanbanTransitionCycle(t, dir, do, id, msgID)
}

func assertRSSMoveRefused(t *testing.T, dir string, do func(string, string, string, bool) *httptest.ResponseRecorder, rssUID int64) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open", err)
	feeds, err := st.ListRSSFeeds()
	mustNoErr(t, "list rss", err)
	mustNoErr(t, "close", st.Close())
	rssID := customSlug(feeds[0].FolderID) + ":" + strconv.FormatInt(rssUID, 10)
	wantStatus(t, "rss read-only refused", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+rssID+`","column":"todo"}`, true), http.StatusForbidden)
}

func assertKanbanTransitionCycle(t *testing.T, dir string, do func(string, string, string, bool) *httptest.ResponseRecorder, id string, msgID int64) {
	t.Helper()
	wantStatus(t, "move todo", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+id+`","column":"todo"}`, true), http.StatusOK)
	assertMessageBoardState(t, dir, msgID, []string{"Client", "Board: Todo"}, objectstore.FlagStatusFlagged)

	wantStatus(t, "move waiting", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+id+`","column":"waiting"}`, true), http.StatusOK)
	assertMessageBoardState(t, dir, msgID, []string{"Client", "Board: Waiting"}, objectstore.FlagStatusFlagged)

	wantStatus(t, "move done", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+id+`","column":"done"}`, true), http.StatusOK)
	assertMessageBoardState(t, dir, msgID, []string{"Client", "Board: Done"}, objectstore.FlagStatusComplete)

	board := do(http.MethodGet, "/api/v1/kanban/board", "", true)
	wantStatus(t, "board", board, http.StatusOK)
	if !strings.Contains(board.Body.String(), `"Proposal"`) || !strings.Contains(board.Body.String(), `"done":[`) {
		t.Fatalf("unexpected board payload: %s", board.Body.String())
	}

	wantStatus(t, "remove", do(http.MethodPost, "/api/v1/kanban/move", `{"id":"`+id+`","column":"none"}`, true), http.StatusOK)
	assertMessageBoardState(t, dir, msgID, []string{"Client"}, objectstore.FlagStatusNone)
}

func assertMessageBoardState(t *testing.T, dir string, msgID int64, wantLabels []string, wantFlag int32) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open", err)
	defer closeStore(st)
	cats, err := st.GetCategories(msgID)
	mustNoErr(t, "cats", err)
	if strings.Join(cats, "|") != strings.Join(wantLabels, "|") {
		t.Fatalf("labels = %v, want %v", cats, wantLabels)
	}
	fl, err := st.GetFollowupFlag(msgID)
	mustNoErr(t, "flag", err)
	if fl.Status != wantFlag {
		t.Fatalf("flag status = %d, want %d", fl.Status, wantFlag)
	}
}
