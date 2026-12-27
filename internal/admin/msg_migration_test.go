package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxmsg"
)

func TestAdminMSGExportImportAndAuth(t *testing.T) {
	// Source: MS-OXMSG spec + Admin migration contract requiring domain-scoped .msg
	// export/import, audit/bodylimit registration, deduplication, dry-run, and
	// rejection of cross-domain callers, invalid UIDs, and corrupt non-CFBF uploads.
	if !isMigrationUploadPath("/admin/migrations/import-msg") || !isMigrationUploadPath("/admin/ui/migration/import-msg") {
		t.Fatal("import-msg routes missing from migrationUploadPaths")
	}
	if !isSensitiveExportPath("/admin/users/alice@acme.test/export-msg") {
		t.Fatal("export-msg route missing from isSensitiveExportPath")
	}
	d, fp := setupMigrationFakeDir(t)
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts, wk := migrationServerWithWorker(t, d, fp)
	if wk == nil {
		t.Fatal("nil worker")
	}
	sess, csrf := loginCookies(t, ts)
	seedMigrationMailbox(t, fp.MaildirFor("alice@acme.test"), "MSG-Admin-Subject")
	if err := os.MkdirAll(fp.MaildirFor("carol@acme.test"), 0o700); err != nil {
		t.Fatalf("mkdir carol: %v", err)
	}
	stCarol, err := objectstore.Open(fp.MaildirFor("carol@acme.test"))
	if err != nil {
		t.Fatalf("open carol: %v", err)
	}
	closeTestStore(t, stCarol)

	assertAdminMSGAuthAndValidation(t, ts, sess, csrf)
	msgBytes := assertAdminMSGExport(t, ts, sess)
	assertAdminMSGImport(t, ts, fp, sess, csrf, msgBytes)
}

func assertAdminMSGAuthAndValidation(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	wantStatus(t, authedGET(t, ts, "/admin/users/bob@other.test/export-msg?folder=Inbox&uid=1", sess), http.StatusForbidden, "cross-domain msg export")
	wantStatus(t, authedGET(t, ts, "/admin/users/alice@acme.test/export-msg?folder=Inbox", sess), http.StatusBadRequest, "missing uid")
	wantStatus(t, authedGET(t, ts, "/admin/users/alice@acme.test/export-msg?folder=Inbox&uid=0", sess), http.StatusBadRequest, "zero uid")
	wantStatus(t, authedGET(t, ts, "/admin/users/alice@acme.test/export-msg?folder=NoSuch&uid=1", sess), http.StatusNotFound, "missing folder")
	wantStatus(t, authedMultipart(t, ts, "/admin/migrations/import-msg", sess, csrf, "file", "bad.msg", []byte("not-cfbf"), map[string]string{"email": "bob@other.test"}, false), http.StatusForbidden, "cross-domain msg import")
	wantStatus(t, authedMultipart(t, ts, "/admin/migrations/import-msg", sess, csrf, "file", "bad.msg", []byte("not-cfbf"), map[string]string{"email": "carol@acme.test"}, false), http.StatusBadRequest, "corrupt msg import")
}

func assertAdminMSGExport(t *testing.T, ts *httptest.Server, sess string) []byte {
	t.Helper()
	resp := authedGET(t, ts, "/admin/users/alice@acme.test/export-msg?folder=Inbox&uid=1", sess)
	raw := readBody(t, resp)
	wantStatus(t, resp, http.StatusOK, "export msg")
	if ct := resp.Header.Get("Content-Type"); ct != "application/vnd.ms-outlook" {
		t.Fatalf("export-msg Content-Type = %q, want application/vnd.ms-outlook", ct)
	}
	if !oxmsg.IsMSG(raw) {
		t.Fatal("export-msg bytes missing CFBF signature")
	}
	return raw
}

func assertAdminMSGImport(t *testing.T, ts *httptest.Server, fp fakePaths, sess, csrf string, msgBytes []byte) {
	t.Helper()
	dryBody := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-msg", sess, csrf, "file", "a.msg", msgBytes, map[string]string{"email": "carol@acme.test", "dry_run": "1"}, false), http.StatusOK, "import msg dry_run")
	wantContains(t, dryBody, `"copied":1`, "dry_run copied 1")

	impBody := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-msg", sess, csrf, "file", "a.msg", msgBytes, map[string]string{"email": "carol@acme.test"}, false), http.StatusOK, "import msg")
	wantContains(t, impBody, `"copied":1`, "first import copied 1")

	dupBody := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-msg", sess, csrf, "file", "a.msg", msgBytes, map[string]string{"email": "carol@acme.test"}, false), http.StatusOK, "import msg dup")
	wantContains(t, dupBody, `"skipped":1`, "dup import skipped 1")

	uiResp := authedMultipart(t, ts, "/admin/ui/migration/import-msg", sess, csrf, "file", "a.msg", msgBytes, map[string]string{"email": "carol@acme.test", "skip_dedup": "1"}, true)
	wantStatus(t, uiResp, http.StatusOK, "ui import msg")

	stCheck, err := objectstore.OpenExisting(fp.MaildirFor("carol@acme.test"))
	if err != nil {
		t.Fatalf("reopen carol: %v", err)
	}
	msgs, lErr := stCheck.ListMessages(int64(mapi.PrivateFIDInbox))
	closeTestStore(t, stCheck)
	if lErr != nil || len(msgs) != 2 {
		t.Fatalf("carol inbox messages = %d err=%v, want 2", len(msgs), lErr)
	}
}
