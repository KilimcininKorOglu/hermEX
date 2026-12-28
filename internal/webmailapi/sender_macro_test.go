package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type macroAuthFake struct {
	directory.StaticAccounts
	rules map[string]string
}

func (f *macroAuthFake) ListRecipientRules(string) ([]directory.RecipientRule, error) {
	out := make([]directory.RecipientRule, 0, len(f.rules))
	for pat, act := range f.rules {
		out = append(out, directory.RecipientRule{Pattern: pat, Action: act})
	}
	return out, nil
}

func (f *macroAuthFake) SetRecipientRule(_, pattern, action string) error {
	if f.rules == nil {
		f.rules = make(map[string]string)
	}
	f.rules[strings.ToLower(pattern)] = action
	return nil
}

func (f *macroAuthFake) DeleteRecipientRule(_, pattern string) (bool, error) {
	key := strings.ToLower(pattern)
	_, ok := f.rules[key]
	delete(f.rules, key)
	return ok, nil
}

func newMacroTestServer(t *testing.T, dir string, unsubClient *http.Client) (*Server, *macroAuthFake, func(string, string) *httptest.ResponseRecorder) {
	t.Helper()
	auth := &macroAuthFake{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: dir}},
		rules:          make(map[string]string),
	}
	secret := []byte("sender-macro-test-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)
	if unsubClient != nil {
		srv.unsubAllowInternal = true
		srv.unsubHTTP = unsubClient
	}
	do := func(body string, withCookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mail/sender-macro", strings.NewReader(body))
		if withCookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: withCookie})
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	tok := mustMintToken(t, secret, sessionClaims{Email: "alice@hermex.test", Mailbox: dir, Exp: time.Now().Add(time.Hour).Unix()})
	return srv, auth, func(body, mode string) *httptest.ResponseRecorder {
		if mode == "anon" {
			return do(body, "")
		}
		return do(body, tok)
	}
}

func seedMacroMailbox(t *testing.T, unsubURL string) (string, int64) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open", err)
	customID, err := st.CreateFolder(nil, "Newsletters")
	mustNoErr(t, "create custom folder", err)
	unsubHdr := ""
	if unsubURL != "" {
		unsubHdr = "Authentication-Results: mail.hermex.test; spf=pass; dkim=pass header.d=vendor.test; dmarc=pass\r\n" +
			"DKIM-Signature: v=1; d=vendor.test; h=from:list-unsubscribe:list-unsubscribe-post; b=sig\r\n" +
			"List-Unsubscribe: <" + unsubURL + ">\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
	}
	now := time.Now().UTC()
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: News <promo@vendor.test>\r\nSubject: Deal 1\r\n"+unsubHdr+"\r\nBuy\r\n"), now, 0)
	mustNoErr(t, "append inbox promo", err)
	_, err = st.AppendMessage(customID, []byte("From: promo@vendor.test\r\nSubject: Deal 2\r\n\r\nBuy more\r\n"), now.Add(-time.Minute), 0)
	mustNoErr(t, "append custom promo", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("From: boss@hermex.test\r\nSubject: Keep\r\n\r\nImportant\r\n"), now.Add(-2*time.Minute), 0)
	mustNoErr(t, "append inbox keep", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDSentItems), []byte("From: promo@vendor.test\r\nSubject: Sent copy\r\n\r\nSkip\r\n"), now.Add(-3*time.Minute), 0)
	mustNoErr(t, "append sent skip", err)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDDeletedItems), []byte("From: promo@vendor.test\r\nSubject: Trash copy\r\n\r\nSkip\r\n"), now.Add(-4*time.Minute), 0)
	mustNoErr(t, "append trash skip", err)
	mustClose(t, st)
	return dir, customID
}

func TestSenderMacroValidationAndDryRun(t *testing.T) {
	dir, customID := seedMacroMailbox(t, "")
	removeEMLCacheForMacro(t, dir)
	_, auth, do := newMacroTestServer(t, dir, nil)

	wantStatus(t, "anon", do(`{"senderEmail":"promo@vendor.test","action":"archive_all"}`, "anon"), http.StatusUnauthorized)
	wantStatus(t, "bad json", do(`{`, "auth"), http.StatusBadRequest)
	wantStatus(t, "bad action", do(`{"senderEmail":"promo@vendor.test","action":"nuke"}`, "auth"), http.StatusBadRequest)
	wantStatus(t, "missing sender", do(`{"action":"archive_all"}`, "auth"), http.StatusBadRequest)
	wantStatus(t, "bare domain", do(`{"senderEmail":"vendor.test","action":"archive_all"}`, "auth"), http.StatusBadRequest)
	wantStatus(t, "wildcard", do(`{"senderEmail":"*@vendor.test","action":"archive_all"}`, "auth"), http.StatusBadRequest)
	wantStatus(t, "crlf", do(`{"senderEmail":"a@b.test\r\nX:1","action":"archive_all"}`, "auth"), http.StatusBadRequest)

	rec := do(`{"senderEmail":"News <PROMO@VENDOR.TEST>","action":"archive_block","dryRun":true}`, "auth")
	res := okBody[senderMacroResponse](t, "dry run", rec)
	if !res.DryRun || res.MatchedCount != 2 || len(res.AffectedFolders) != 2 {
		t.Fatalf("unexpected dry run response: %+v", res)
	}
	if len(auth.rules) != 0 {
		t.Fatalf("dry run mutated recipient rules: %+v", auth.rules)
	}
	assertMacroFolderCounts(t, dir, customID, 2, 1, 0, 1)
	assertMacroEMLUnchanged(t, dir)

	emptyRec := do(`{"senderEmail":"nobody@vendor.test","action":"archive_all","dryRun":true}`, "auth")
	if !strings.Contains(emptyRec.Body.String(), `"affectedFolders":[]`) {
		t.Fatalf("empty result must encode affectedFolders:[], got %s", emptyRec.Body.String())
	}
}

func TestSenderMacroArchiveBlockAndUnsubscribe(t *testing.T) {
	var hits atomic.Int32
	unsubSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer unsubSrv.Close()

	dir, customID := seedMacroMailbox(t, unsubSrv.URL+"/unsub")
	_, auth, do := newMacroTestServer(t, dir, unsubSrv.Client())

	rec := do(`{"senderEmail":"promo@vendor.test","action":"archive_block_unsubscribe"}`, "auth")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST sender-macro = %d (%s)", rec.Code, rec.Body.String())
	}
	var res senderMacroResponse
	mustNoErr(t, "decode", json.Unmarshal(rec.Body.Bytes(), &res))
	if res.ArchivedCount != 2 || !res.SenderBlocked || res.UnsubscribeStatus != "unsubscribed" {
		t.Fatalf("unexpected execute response: %+v", res)
	}
	if hits.Load() != 1 {
		t.Fatalf("one-click POST hits = %d, want 1", hits.Load())
	}
	if auth.rules["promo@vendor.test"] != directory.SenderBlock {
		t.Fatalf("expected block rule saved, got %+v", auth.rules)
	}
	assertMacroFolderCounts(t, dir, customID, 1, 0, 2, 1)
}

func TestSenderMacroDeleteAndBlock(t *testing.T) {
	dir, customID := seedMacroMailbox(t, "")
	_, auth, do := newMacroTestServer(t, dir, nil)

	res := okBody[senderMacroResponse](t, "delete_block", do(`{"senderEmail":"promo@vendor.test","action":"delete_block"}`, "auth"))
	if res.DeletedCount != 2 || !res.SenderBlocked {
		t.Fatalf("unexpected delete_block response: %+v", res)
	}
	if auth.rules["promo@vendor.test"] != directory.SenderBlock {
		t.Fatalf("expected block rule saved, got %+v", auth.rules)
	}
	assertMacroFolderCounts(t, dir, customID, 1, 0, 0, 3)
}

func assertMacroFolderCounts(t *testing.T, dir string, customID int64, wantInbox, wantCustom, wantArchive, wantTrash int) {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "reopen", err)
	defer mustClose(t, st)
	checks := []struct {
		name string
		fid  int64
		want int
	}{
		{"inbox", int64(mapi.PrivateFIDInbox), wantInbox},
		{"custom", customID, wantCustom},
		{"archive", int64(mapi.PrivateFIDArchive), wantArchive},
		{"trash", int64(mapi.PrivateFIDDeletedItems), wantTrash},
	}
	for _, ch := range checks {
		msgs, listErr := st.ListMessages(ch.fid)
		mustNoErr(t, "list "+ch.name, listErr)
		if len(msgs) != ch.want {
			t.Fatalf("%s count = %d, want %d", ch.name, len(msgs), ch.want)
		}
	}
}

func removeEMLCacheForMacro(t *testing.T, dir string) {
	t.Helper()
	emlDir := filepath.Join(dir, "eml")
	entries, err := os.ReadDir(emlDir)
	if os.IsNotExist(err) {
		return
	}
	mustNoErr(t, "read eml", err)
	for _, e := range entries {
		mustNoErr(t, "rm eml", os.RemoveAll(filepath.Join(emlDir, e.Name())))
	}
}

func assertMacroEMLUnchanged(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "eml"))
	if os.IsNotExist(err) {
		return
	}
	mustNoErr(t, "read eml", err)
	if len(entries) != 0 {
		t.Fatalf("dry run wrote %d eml cache entries", len(entries))
	}
}
