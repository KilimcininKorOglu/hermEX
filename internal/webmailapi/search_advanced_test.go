package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func seedAdvancedSearchMailbox(t *testing.T, mailbox string) {
	t.Helper()
	st, err := objectstore.Open(mailbox)
	if err != nil {
		t.Fatal(err)
	}
	projects, err := st.CreateFolder(nil, "Projects")
	if err != nil {
		t.Fatal(err)
	}
	q4, err := st.CreateFolder(&projects, "Q4-Archive")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1720000000, 0)
	infoCustom, err := st.AppendMessage(q4, []byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: UniqueNeedleCustom\r\n\r\ncustom folder body\r\n"), now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCategories(infoCustom.ID, []string{"VIP Client"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(mapi.PrivateFIDJunk, []byte("From: spammer@hermex.test\r\nSubject: UniqueNeedleSpam\r\n\r\nspam\r\n"), now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(mapi.PrivateFIDDeletedItems, []byte("From: trash@hermex.test\r\nSubject: UniqueNeedleTrash\r\n\r\ntrash\r\n"), now, 0); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
}

func assertSearchSubjects(t *testing.T, srv *Server, secret []byte, mailbox, rawQ string, want []string) searchResponse {
	t.Helper()
	res := runSearch(t, srv, secret, mailbox, url.QueryEscape(rawQ))
	if len(res.Emails) != len(want) {
		t.Fatalf("query %q returned %d results (%+v), want %d (%v)", rawQ, len(res.Emails), res.Emails, len(want), want)
	}
	for i, w := range want {
		if res.Emails[i].Subject != w {
			t.Fatalf("query %q result[%d].Subject = %q, want %q", rawQ, i, res.Emails[i].Subject, w)
		}
	}
	return res
}

func TestSearchCustomAndNestedFolders(t *testing.T) {
	srv, secret, mailbox := searchTestServer(t)
	seedAdvancedSearchMailbox(t, mailbox)

	defRes := assertSearchSubjects(t, srv, secret, mailbox, "UniqueNeedle", []string{"UniqueNeedleCustom"})
	if len(defRes.Emails[0].Labels) != 1 || defRes.Emails[0].Labels[0] != "VIP Client" {
		t.Fatalf("default search labels = %v, want [VIP Client]", defRes.Emails[0].Labels)
	}
	assertSearchSubjects(t, srv, secret, mailbox, `category:"OtherCat" UniqueNeedle`, nil)
	assertSearchSubjects(t, srv, secret, mailbox, `category:"VIP Client"`, []string{"UniqueNeedleCustom"})
	assertSearchSubjects(t, srv, secret, mailbox, "in:trash UniqueNeedle", []string{"UniqueNeedleTrash"})
	assertSearchSubjects(t, srv, secret, mailbox, "in:spam UniqueNeedle", []string{"UniqueNeedleSpam"})
	assertSearchSubjects(t, srv, secret, mailbox, "in:Projects UniqueNeedle", []string{"UniqueNeedleCustom"})

	allRes := runSearch(t, srv, secret, mailbox, url.QueryEscape("in:all UniqueNeedle"))
	if len(allRes.Emails) != 3 {
		t.Fatalf("in:all count = %d, want 3", len(allRes.Emails))
	}
}

func TestSearchDateSizeAndNegationKQL(t *testing.T) {
	srv, secret, mailbox := searchTestServer(t)
	seedAdvancedSearchMailbox(t, mailbox)

	assertSearchSubjects(t, srv, secret, mailbox, "after:2024-07-01 before:2024-07-05 UniqueNeedle", []string{"UniqueNeedleCustom"})
	assertSearchSubjects(t, srv, secret, mailbox, "after:2024-08-01 UniqueNeedle", nil)
	assertSearchSubjects(t, srv, secret, mailbox, "size:>100b size:<10k UniqueNeedle", []string{"UniqueNeedleCustom"})
	assertSearchSubjects(t, srv, secret, mailbox, `in:all UniqueNeedle -category:"VIP Client" -in:trash`, []string{"UniqueNeedleSpam"})
}

func TestSearchSharedMailboxPermissionFilter(t *testing.T) {
	f := newSharedMessageFixture(t, mapi.RightsReviewer, false)
	st, err := objectstore.Open(f.shared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(mapi.PrivateFIDSentItems, []byte("From: a@hermex.test\r\nSubject: SharedSecretSentMsg\r\n\r\nhidden\r\n"), time.Unix(1720000000, 0), 0); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	rec := f.do(http.MethodGet, "/api/v1/search?owner=team@hermex.test&q=message", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("shared search status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), f.sharedSubject) {
		t.Fatalf("shared search missing readable inbox hit: %s", rec.Body.String())
	}
	recHidden := f.do(http.MethodGet, "/api/v1/search?owner=team@hermex.test&q=SharedSecretSentMsg", "")
	if recHidden.Code != http.StatusOK {
		t.Fatalf("shared search hidden status = %d: %s", recHidden.Code, recHidden.Body.String())
	}
	var hiddenOut searchResponse
	if err := json.Unmarshal(recHidden.Body.Bytes(), &hiddenOut); err != nil {
		t.Fatalf("unmarshal hidden shared search: %v", err)
	}
	if len(hiddenOut.Emails) != 0 {
		t.Fatalf("shared search leaked unreadable sent folder: %+v", hiddenOut.Emails)
	}
	unauth := f.do(http.MethodGet, "/api/v1/search?owner=carol@hermex.test&q=Shared", "")
	if unauth.Code != http.StatusNotFound && unauth.Code != http.StatusForbidden {
		t.Fatalf("unauthorized shared search = %d, want 403/404", unauth.Code)
	}
}

func TestSearchOversizedQueryReturnsBadRequest(t *testing.T) {
	srv, secret, mailbox := searchTestServer(t)
	rec := authedGetAs(t, srv, secret, "alice@hermex.test", mailbox, "/api/v1/search?q="+strings.Repeat("a", 5000))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized query status = %d, want 400", rec.Code)
	}
}
