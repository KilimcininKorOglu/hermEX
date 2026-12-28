package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type rssTestAuth struct {
	directory.StaticAccounts
	policy directory.RSSSettings
}

func (a *rssTestAuth) GetRSSSettings() (directory.RSSSettings, bool, error) {
	return a.policy, true, nil
}

func newRSSTestServer(t *testing.T, dir string, policy directory.RSSSettings, client *http.Client) (*Server, func(string, string, string, bool) *httptest.ResponseRecorder) {
	t.Helper()
	auth := &rssTestAuth{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: dir}},
		policy:         policy,
	}
	secret := []byte("rss-webmail-test-secret")
	srv := NewServer(auth, auth, nil, "mail.hermex.test", secret, "", false)
	if client != nil {
		srv.unsubAllowInternal = true
		srv.unsubHTTP = client
	}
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

func seedRSSMailbox(t *testing.T) (string, uint32) {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open", err)
	raw := []byte("From: sender@example.test\r\nTo: alice@hermex.test\r\nSubject: Normal\r\nDate: Mon, 01 Dec 2025 10:00:00 +0000\r\n\r\nhi")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now().UTC(), 0)
	mustNoErr(t, "append inbox", err)
	mustNoErr(t, "close", st.Close())
	return dir, info.UID
}

func decodeJSONMap(t *testing.T, body *bytes.Buffer) map[string]any {
	t.Helper()
	var out map[string]any
	mustNoErr(t, "decode json", json.Unmarshal(body.Bytes(), &out))
	return out
}

func TestRSSUnauthAndDisabledPolicy(t *testing.T) {
	dir, uid := seedRSSMailbox(t)
	if uid == 0 {
		t.Fatal("expected nonzero inbox UID")
	}
	policy := directory.DefaultRSSSettings()
	policy.Enabled = false
	srv, do := newRSSTestServer(t, dir, policy, nil)
	if srv == nil {
		t.Fatal("expected server")
	}
	wantStatus(t, "unauth settings", do(http.MethodGet, "/api/v1/rss/settings", "", false), http.StatusUnauthorized)
	wantStatus(t, "unauth list", do(http.MethodGet, "/api/v1/rss/feeds", "", false), http.StatusUnauthorized)
	wantStatus(t, "unauth create", do(http.MethodPost, "/api/v1/rss/feeds", `{"url":"https://example.test/feed.xml"}`, false), http.StatusUnauthorized)
	wantStatus(t, "disabled create", do(http.MethodPost, "/api/v1/rss/feeds", `{"url":"https://example.test/feed.xml"}`, true), http.StatusForbidden)
	wantStatus(t, "disabled refresh", do(http.MethodPost, "/api/v1/rss/feeds/1/refresh", "{}", true), http.StatusForbidden)
	wantStatus(t, "disabled refresh-all", do(http.MethodPost, "/api/v1/rss/refresh-all", "{}", true), http.StatusForbidden)
}

func TestRSSRejectsSSRFAndQuota(t *testing.T) {
	dir, uid := seedRSSMailbox(t)
	if uid == 0 {
		t.Fatal("expected nonzero inbox UID")
	}
	policy := directory.DefaultRSSSettings()
	policy.MaxFeedsPerUser = 1
	srv, do := newRSSTestServer(t, dir, policy, nil)
	if srv == nil {
		t.Fatal("expected server")
	}
	blocked := []string{
		"http://127.0.0.1/rss.xml",
		"https://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
	}
	for i := range blocked {
		rec := do(http.MethodPost, "/api/v1/rss/feeds", `{"name":"Bad","url":"`+blocked[i]+`"}`, true)
		wantStatus(t, "ssrf "+blocked[i], rec, http.StatusBadRequest)
	}
	assertRSSQuotaEnforced(t, dir)
}

func assertRSSQuotaEnforced(t *testing.T, dir string) {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/one.xml" {
			w.Header().Set("Content-Type", "application/rss+xml")
			_, err := w.Write([]byte(`<rss version="2.0"><channel><title>One</title><item><guid>1</guid><title>Item 1</title><link>https://example.test/1</link></item></channel></rss>`))
			mustNoErr(t, "write rss", err)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()
	policy := directory.DefaultRSSSettings()
	policy.MaxFeedsPerUser = 1
	srv, do := newRSSTestServer(t, dir, policy, ts.Client())
	if srv == nil {
		t.Fatal("expected server")
	}
	wantStatus(t, "first feed", do(http.MethodPost, "/api/v1/rss/feeds", `{"name":"One","url":"`+ts.URL+`/one.xml"}`, true), http.StatusCreated)
	wantStatus(t, "quota exceeded", do(http.MethodPost, "/api/v1/rss/feeds", `{"name":"Two","url":"`+ts.URL+`/two.xml"}`, true), http.StatusBadRequest)
}

func newMockRSSServer(t *testing.T, phase *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/atom.xml" {
			w.Header().Set("Content-Type", "application/atom+xml")
			_, err := w.Write([]byte(`<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom Feed</title><entry><id>a1</id><title>Atom Entry</title><link href="https://example.test/a1"/><summary>hello</summary><updated>2025-12-01T10:00:00Z</updated></entry></feed>`))
			mustNoErr(t, "write atom", err)
			return
		}
		serveRSSPhases(t, w, r, phase.Load())
	}))
}

func serveRSSPhases(t *testing.T, w http.ResponseWriter, r *http.Request, p int32) {
	t.Helper()
	if p == 1 && r.Header.Get("If-None-Match") == `"v1"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/rss+xml")
	if p == 2 {
		w.Header().Set("ETag", `"v2"`)
		_, err := w.Write([]byte(`<rss version="2.0"><channel><title>News</title><item><guid>g1</guid><title>First</title><link>https://example.test/1</link></item><item><guid>g2</guid><title>Second</title><link>https://example.test/2</link></item></channel></rss>`))
		mustNoErr(t, "write rss v2", err)
		return
	}
	w.Header().Set("ETag", `"v1"`)
	_, err := w.Write([]byte(`<rss version="2.0"><channel><title>News</title><item><guid>g1</guid><title>First</title><link>https://example.test/1</link></item></channel></rss>`))
	mustNoErr(t, "write rss v1", err)
}

func TestRSSSubscribeRefreshMoveCopyDelete(t *testing.T) {
	dir, uid := seedRSSMailbox(t)
	var phase atomic.Int32
	ts := newMockRSSServer(t, &phase)
	defer ts.Close()
	policy := directory.DefaultRSSSettings()
	srv, do := newRSSTestServer(t, dir, policy, ts.Client())
	if srv == nil {
		t.Fatal("expected server")
	}
	rec := do(http.MethodPost, "/api/v1/rss/feeds", `{"name":"News","url":"`+ts.URL+`/rss.xml"}`, true)
	wantStatus(t, "create rss", rec, http.StatusCreated)
	created := decodeJSONMap(t, rec.Body)
	feedID := strconv.FormatInt(int64(created["id"].(float64)), 10)
	folderSlug := created["folderId"].(string)
	if int(created["itemCount"].(float64)) != 1 || int(created["added"].(float64)) != 1 {
		t.Fatalf("unexpected initial counts: %+v", created)
	}
	wantStatus(t, "create atom", do(http.MethodPost, "/api/v1/rss/feeds", `{"name":"Atom","url":"`+ts.URL+`/atom.xml"}`, true), http.StatusCreated)
	assertMailboxesAndGuards(t, do, uid, folderSlug)
	assertRSSRefreshUpdateDelete(t, do, &phase, feedID, policy.MinRefreshSec)
}

func assertMailboxesAndGuards(t *testing.T, do func(string, string, string, bool) *httptest.ResponseRecorder, uid uint32, folderSlug string) {
	t.Helper()
	mbRec := do(http.MethodGet, "/api/v1/mailboxes", "", true)
	wantStatus(t, "mailboxes", mbRec, http.StatusOK)
	mbData := decodeJSONMap(t, mbRec.Body)
	rootSlug := findRSSRootSlug(t, mbData["folders"].([]any), folderSlug)
	msgID := "inbox:" + strconv.FormatUint(uint64(uid), 10)
	wantStatus(t, "move into rss refused", do(http.MethodPost, "/api/v1/mail/move", `{"id":"`+msgID+`","to":"`+folderSlug+`"}`, true), http.StatusForbidden)
	wantStatus(t, "copy into rss refused", do(http.MethodPost, "/api/v1/mail/copy", `{"id":"`+msgID+`","to":"`+folderSlug+`"}`, true), http.StatusForbidden)
	wantStatus(t, "delete rss root refused", do(http.MethodDelete, "/api/v1/folders/"+rootSlug, "", true), http.StatusForbidden)
}

func findRSSRootSlug(t *testing.T, rawFolders []any, feedSlug string) string {
	t.Helper()
	rootSlug := ""
	seenFeed := false
	for i := range rawFolders {
		f := rawFolders[i].(map[string]any)
		if f["kind"] == "rss-root" && f["readOnly"] == true {
			rootSlug = f["id"].(string)
		}
		if f["id"] == feedSlug && f["kind"] == "rss" && f["readOnly"] == true {
			seenFeed = true
		}
	}
	if rootSlug == "" || !seenFeed {
		t.Fatalf("missing readOnly rss annotations: root=%q feed=%v", rootSlug, seenFeed)
	}
	return rootSlug
}

func assertRSSRefreshUpdateDelete(t *testing.T, do func(string, string, string, bool) *httptest.ResponseRecorder, phase *atomic.Int32, feedID string, minRefresh int) {
	t.Helper()
	phase.Store(1)
	r304 := do(http.MethodPost, "/api/v1/rss/feeds/"+feedID+"/refresh", "{}", true)
	wantStatus(t, "refresh 304", r304, http.StatusOK)
	d304 := decodeJSONMap(t, r304.Body)
	if int(d304["added"].(float64)) != 0 || d304["feed"].(map[string]any)["lastStatus"] != "not_modified" {
		t.Fatalf("unexpected 304 result: %+v", d304)
	}
	upd := do(http.MethodPut, "/api/v1/rss/feeds/"+feedID, `{"name":"Tech News","refreshIntervalSec":1}`, true)
	wantStatus(t, "update feed", upd, http.StatusOK)
	dUpd := decodeJSONMap(t, upd.Body)
	if dUpd["name"] != "Tech News" || int(dUpd["refreshIntervalSec"].(float64)) != minRefresh {
		t.Fatalf("unexpected updated feed: %+v", dUpd)
	}
	phase.Store(2)
	rAll := do(http.MethodPost, "/api/v1/rss/refresh-all", "{}", true)
	wantStatus(t, "refresh all", rAll, http.StatusOK)
	if int(decodeJSONMap(t, rAll.Body)["added"].(float64)) != 1 {
		t.Fatalf("expected 1 new item across refresh-all")
	}
	wantStatus(t, "delete feed", do(http.MethodDelete, "/api/v1/rss/feeds/"+feedID, "", true), http.StatusOK)
	list := decodeJSONMap(t, do(http.MethodGet, "/api/v1/rss/feeds", "", true).Body)
	if len(list["feeds"].([]any)) != 1 {
		t.Fatalf("expected 1 remaining feed after delete, got %+v", list["feeds"])
	}
}
