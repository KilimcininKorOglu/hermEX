package admin

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type fakeMigrationWorker struct {
	woken    int
	canceled []int64
}

func (f *fakeMigrationWorker) Wake() { f.woken++ }

func (f *fakeMigrationWorker) Cancel(jobID int64) { f.canceled = append(f.canceled, jobID) }

func setupMigrationFakeDir(t *testing.T) (*fakeDir, fakePaths) {
	t.Helper()
	root := t.TempDir()
	fp := fakePaths{root: root}
	d := &fakeDir{
		authOK: true,
		uid:    7,
		roles:  []directory.AdminRole{{Role: directory.AdminSystem}},
		domains: []directory.DomainInfo{
			{ID: 1, Name: "acme.test"},
			{ID: 2, Name: "other.test"},
		},
		users: []directory.UserInfo{
			{ID: 10, Username: "alice@acme.test", DomainID: 1},
			{ID: 11, Username: "carol@acme.test", DomainID: 1},
			{ID: 12, Username: "bob@other.test", DomainID: 2},
		},
		knownUsers: map[string]directory.UserDetail{
			"alice@acme.test": {ID: 10, Username: "alice@acme.test", DomainID: 1, Maildir: fp.MaildirFor("alice@acme.test")},
			"carol@acme.test": {ID: 11, Username: "carol@acme.test", DomainID: 1, Maildir: fp.MaildirFor("carol@acme.test")},
			"bob@other.test":  {ID: 12, Username: "bob@other.test", DomainID: 2, Maildir: fp.MaildirFor("bob@other.test")},
		},
	}
	return d, fp
}

func migrationServerWithWorker(t *testing.T, d Directory, fp Paths) (*httptest.Server, *fakeMigrationWorker) {
	t.Helper()
	srv := NewServer(d, fp, []byte("test-secret"))
	srv.store = &fakeStore{}
	wk := &fakeMigrationWorker{}
	srv.SetMigrationWorker(wk)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, wk
}

func seedMigrationMailbox(t *testing.T, maildir, subject string) {
	t.Helper()
	if err := os.MkdirAll(maildir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", maildir, err)
	}
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatalf("objectstore.Open(%s): %v", maildir, err)
	}
	raw := []byte("From: sender@acme.test\r\nTo: alice@acme.test\r\nSubject: " + subject + "\r\nMessage-ID: <" + subject + "@acme.test>\r\n\r\nHello migration body.\r\n")
	msg, err := oxcmail.Import(raw, st.ExportOptions())
	if err != nil {
		closeTestStore(t, st)
		t.Fatalf("oxcmail.Import: %v", err)
	}
	if _, err := st.ImportMAPIMessage(int64(mapi.PrivateFIDInbox), msg, time.Now(), objectstore.FlagSeen); err != nil {
		closeTestStore(t, st)
		t.Fatalf("ImportMAPIMessage: %v", err)
	}
	closeTestStore(t, st)
}

func closeTestStore(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
}

func authedMultipart(t *testing.T, ts *httptest.Server, path, session, csrf, fieldName, fileName string, fileBytes []byte, extra map[string]string, uiCSRF bool) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range extra {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField %s: %v", k, err)
		}
	}
	part, err := mw.CreateFormFile(fieldName, fileName)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(fileBytes); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}
	req := newRequest(t, http.MethodPost, ts.URL+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
		req.Header.Set(csrfHeader, csrf)
	}
	if uiCSRF {
		req.Header.Set("HX-Request", "true")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func TestAdminMigrationSettingsAndBodyLimit(t *testing.T) {
	d, fp := setupMigrationFakeDir(t)
	ts, wk := migrationServerWithWorker(t, d, fp)
	sess, csrf := loginCookies(t, ts)

	resp := authedGET(t, ts, "/admin/migration-settings", sess)
	body := wantBody(t, resp, http.StatusOK, "get migration settings")
	wantContains(t, body, "536870912", "default 512 MiB cap")

	bad := authedPUT(t, ts, "/admin/migration-settings", sess, csrf, `{"max_upload_bytes":1024}`)
	wantStatus(t, bad, http.StatusBadRequest, "too small upload cap")

	putResp := authedPUT(t, ts, "/admin/migration-settings", sess, csrf,
		`{"max_upload_bytes":2097152,"max_concurrent_jobs":4,"imap_batch_size":80}`)
	wantStatus(t, putResp, http.StatusOK, "update migration settings")

	// Exceeding configured 2 MiB on exempt upload route requires auth+CSRF first, then hits 413.
	bigPayload := bytes.Repeat([]byte("A"), (2<<20)+4096)
	unauthBig := authedMultipart(t, ts, "/admin/migrations/import-mbox", "", "", "file", "big.mbox", bigPayload, map[string]string{"email": "alice@acme.test"}, false)
	wantStatus(t, unauthBig, http.StatusUnauthorized, "unauth upload refused before body limit")

	bigResp := authedMultipart(t, ts, "/admin/migrations/import-mbox", sess, csrf, "file", "big.mbox", bigPayload, map[string]string{"email": "alice@acme.test"}, false)
	wantStatus(t, bigResp, http.StatusRequestEntityTooLarge, "oversized mbox upload hits live limit")

	// Upload above 1 MiB default maxRequestBody (1.5 MiB) succeeds while cap is 2 MiB.
	seedMigrationMailbox(t, fp.MaildirFor("alice@acme.test"), "before-big")
	midCSV := "email,password,display_name\nu@acme.test,StrongPass123!," + strings.Repeat("x", (1<<20)+(256<<10)) + "\n"
	okBig := authedMultipart(t, ts, "/admin/bulk/users", sess, csrf, "file", "users.csv", []byte(midCSV), map[string]string{"dry_run": "1"}, false)
	wantStatus(t, okBig, http.StatusOK, "bulk csv over 1 MiB default succeeds within 2 MiB cap")
	if wk.woken != 0 || len(wk.canceled) != 0 {
		t.Fatalf("unexpected worker calls: woken=%d canceled=%v", wk.woken, wk.canceled)
	}

	// Non-exempt JSON endpoint remains capped at maxRequestBody (1 MiB).
	oversizedJSON := `{"email":"alice@acme.test","host":"` + strings.Repeat("h", maxRequestBody+1024) + `"}`
	respNonExempt := authedPOST(t, ts, "/admin/migrations/imap", sess, csrf, oversizedJSON)
	if respNonExempt.StatusCode == http.StatusCreated {
		t.Fatal("non-exempt IMAP endpoint accepted body larger than 1 MiB")
	}
	closeBody(t, respNonExempt.Body)

	// Domain admin cannot modify migration settings.
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	domSess, domCSRF := loginCookies(t, ts)
	wantStatus(t, authedGET(t, ts, "/admin/migration-settings", domSess), http.StatusForbidden, "domain admin get settings")
	wantStatus(t, authedPUT(t, ts, "/admin/migration-settings", domSess, domCSRF, `{"max_upload_bytes":2097152}`), http.StatusForbidden, "domain admin put settings")
}

func TestAdminMigrationIMAPScopeAndLifecycle(t *testing.T) {
	d, fp := setupMigrationFakeDir(t)
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts, wk := migrationServerWithWorker(t, d, fp)
	domSess, domCSRF := loginCookies(t, ts)

	// Foreign domain target refused.
	forReq := `{"email":"bob@other.test","host":"imap.other.test","port":993,"tls":"ssl","username":"bob","password":"secret"}`
	wantStatus(t, authedPOST(t, ts, "/admin/migrations/imap", domSess, domCSRF, forReq), http.StatusForbidden, "cross-domain imap migration")

	// Own domain target accepted, password never echoed.
	ownReq := `{"email":"alice@acme.test","host":"imap.acme.test","port":993,"tls":"ssl","username":"alice","password":"secret-imap-pass"}`
	body := wantBody(t, authedPOST(t, ts, "/admin/migrations/imap", domSess, domCSRF, ownReq), http.StatusCreated, "create imap migration")
	if strings.Contains(body, "secret-imap-pass") {
		t.Fatalf("response leaked source password: %s", body)
	}
	if wk.woken < 1 {
		t.Fatalf("worker Wake() not called")
	}

	// Seed a foreign domain job directly to test list filtering and single-job authz.
	foreignID, err := d.CreateMigrationJob(directory.MigrationJob{
		Kind: directory.MigrationKindIMAPSync, DomainID: 2, TargetEmail: "bob@other.test", SourceHost: "imap.other.test",
	})
	if err != nil {
		t.Fatalf("seed foreign job: %v", err)
	}
	listBody := wantBody(t, authedGET(t, ts, "/admin/migrations", domSess), http.StatusOK, "list scoped migrations")
	wantContains(t, listBody, "alice@acme.test", "own domain job visible")
	if strings.Contains(listBody, "bob@other.test") {
		t.Fatalf("domain admin leaked foreign domain migration job: %s", listBody)
	}
	wantStatus(t, authedGET(t, ts, "/admin/migrations/2", domSess), http.StatusForbidden, "get foreign job forbidden")
	wantStatus(t, authedPOST(t, ts, "/admin/migrations/2/cancel", domSess, domCSRF, `{}`), http.StatusForbidden, "cancel foreign job forbidden")
	if foreignID != 2 {
		t.Fatalf("foreignID = %d, want 2", foreignID)
	}

	// Cancel and resume own job #1.
	wantStatus(t, authedPOST(t, ts, "/admin/migrations/1/cancel", domSess, domCSRF, `{}`), http.StatusOK, "cancel own job")
	if len(wk.canceled) != 1 || wk.canceled[0] != 1 {
		t.Fatalf("worker Cancel = %v, want [1]", wk.canceled)
	}
	wantStatus(t, authedPOST(t, ts, "/admin/migrations/1/resume", domSess, domCSRF, `{"password":"new-secret"}`), http.StatusOK, "resume own job")
	if wk.woken < 2 {
		t.Fatalf("worker Wake() not called on resume")
	}
}

func TestAdminArchiveExportImportAndCSVBulk(t *testing.T) {
	d, fp := setupMigrationFakeDir(t)
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts, wk := migrationServerWithWorker(t, d, fp)
	sess, csrf := loginCookies(t, ts)
	if wk == nil {
		t.Fatal("nil worker")
	}

	verifyAdminArchiveRoundtrip(t, ts, fp, sess, csrf)
	verifyAdminBulkCSV(t, ts, sess, csrf)
}

func verifyAdminArchiveRoundtrip(t *testing.T, ts *httptest.Server, fp fakePaths, sess, csrf string) {
	t.Helper()
	seedMigrationMailbox(t, fp.MaildirFor("alice@acme.test"), "Archive-Subject-1")
	if err := os.MkdirAll(fp.MaildirFor("carol@acme.test"), 0o700); err != nil {
		t.Fatalf("mkdir carol: %v", err)
	}
	stCarol, err := objectstore.Open(fp.MaildirFor("carol@acme.test"))
	if err != nil {
		t.Fatalf("open carol: %v", err)
	}
	closeTestStore(t, stCarol)

	wantStatus(t, authedGET(t, ts, "/admin/users/bob@other.test/export-mbox", sess), http.StatusForbidden, "cross-domain mbox export")
	mboxResp := authedGET(t, ts, "/admin/users/alice@acme.test/export-mbox", sess)
	mboxBytes := readBody(t, mboxResp)
	wantStatus(t, mboxResp, http.StatusOK, "export mbox")
	wantContains(t, string(mboxBytes), "Archive-Subject-1", "mbox export contains message")

	pstResp := authedGET(t, ts, "/admin/users/alice@acme.test/export-pst", sess)
	pstBytes := readBody(t, pstResp)
	wantStatus(t, pstResp, http.StatusOK, "export pst")
	if len(pstBytes) < 4 || string(pstBytes[:4]) != "!BDN" {
		t.Fatalf("export-pst missing !BDN header")
	}

	mboxImp := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-mbox", sess, csrf, "file", "a.mbox", mboxBytes, map[string]string{"email": "carol@acme.test"}, false), http.StatusOK, "import mbox")
	wantContains(t, mboxImp, `"copied":1`, "mbox import copied 1")

	pstImp := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-pst", sess, csrf, "file", "a.pst", pstBytes, map[string]string{"email": "carol@acme.test", "skip_dedup": "1"}, false), http.StatusOK, "import pst")
	wantContains(t, pstImp, `"copied":1`, "pst import copied 1")

	stCheck, err := objectstore.OpenExisting(fp.MaildirFor("carol@acme.test"))
	if err != nil {
		t.Fatalf("reopen carol: %v", err)
	}
	msgs, err := stCheck.ListMessages(int64(mapi.PrivateFIDInbox))
	closeTestStore(t, stCheck)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("carol inbox messages = %d err=%v, want 2", len(msgs), err)
	}

	verifyAdminContactsExportImport(t, ts, sess, csrf)
}

func verifyAdminContactsExportImport(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	wantStatus(t, authedGET(t, ts, "/admin/users/bob@other.test/export-contacts", sess), http.StatusForbidden, "cross-domain contacts export")

	csvIn := "Display Name,E-mail Address,Mobile Phone\r\nAdmin Contact,adm@acme.test,+90 532 100 0000\r\n"
	impOut := wantBody(t, authedMultipart(t, ts, "/admin/migrations/import-contacts", sess, csrf, "file", "contacts.csv", []byte(csvIn),
		map[string]string{"email": "alice@acme.test", "duplicate_policy": "skip"}, false), http.StatusOK, "import contacts csv")
	wantContains(t, impOut, `"created":1`, "admin import contacts created=1")

	vcfResp := authedGET(t, ts, "/admin/users/alice@acme.test/export-contacts?format=vcf&version=4.0", sess)
	vcfBytes := readBody(t, vcfResp)
	wantStatus(t, vcfResp, http.StatusOK, "export contacts vcf")
	wantContains(t, string(vcfBytes), "adm@acme.test", "exported vcf contains imported contact")

	csvResp := authedGET(t, ts, "/admin/users/alice@acme.test/export-contacts?format=csv", sess)
	csvBytes := readBody(t, csvResp)
	wantStatus(t, csvResp, http.StatusOK, "export contacts csv")
	wantContains(t, string(csvBytes), "'+90 532 100 0000", "exported csv neutralizes + phone")
}

func verifyAdminBulkCSV(t *testing.T, ts *httptest.Server, sess, csrf string) {
	t.Helper()
	userCSV := "email,password,display_name,quota_mb\n" +
		"newuser@acme.test,StrongPass123!,New User,256\n" +
		"intruder@other.test,StrongPass123!,Intruder,256\n"
	userResp := wantBody(t, authedMultipart(t, ts, "/admin/bulk/users", sess, csrf, "file", "users.csv", []byte(userCSV), nil, false), http.StatusOK, "bulk users")
	var sum struct {
		Created int `json:"created"`
		Failed  int `json:"failed"`
	}
	if uErr := json.Unmarshal([]byte(userResp), &sum); uErr != nil || sum.Created != 1 || sum.Failed != 1 {
		t.Fatalf("bulk users = %s err=%v", userResp, uErr)
	}

	aliasCSV := "alias,main\nsales@acme.test,alice@acme.test\nhijack@acme.test,bob@other.test\n"
	aliasResp := wantBody(t, authedMultipart(t, ts, "/admin/bulk/aliases", sess, csrf, "file", "aliases.csv", []byte(aliasCSV), nil, false), http.StatusOK, "bulk aliases")
	if uErr := json.Unmarshal([]byte(aliasResp), &sum); uErr != nil || sum.Created != 1 || sum.Failed != 1 {
		t.Fatalf("bulk aliases = %s err=%v", aliasResp, uErr)
	}
}

func TestAdminMigrationUIScopedAndCSRF(t *testing.T) {
	d, fp := setupMigrationFakeDir(t)
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts, wk := migrationServerWithWorker(t, d, fp)
	if wk == nil {
		t.Fatal("nil worker")
	}
	sess, csrf := loginCookies(t, ts)

	page := wantBody(t, authedGET(t, ts, "/admin/ui/migration", sess), http.StatusOK, "migration UI page for domain admin")
	wantContains(t, page, "alice@acme.test", "scoped user shown")
	if strings.Contains(page, "bob@other.test") {
		t.Fatalf("migration UI leaked foreign domain user: %s", page)
	}

	// CSRF enforced on multipart UI upload before reading oversized payload.
	badCSRF := authedMultipart(t, ts, "/admin/ui/migration/bulk-users", sess, csrf, "file", "u.csv", []byte("email\nx@acme.test\n"), nil, true)
	closeBody(t, badCSRF.Body)
	mismatchReq := newRequest(t, http.MethodPost, ts.URL+"/admin/ui/migration/bulk-users", strings.NewReader("--bad"))
	mismatchReq.Header.Set("Content-Type", "multipart/form-data; boundary=bad")
	mismatchReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	mismatchReq.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	mismatchReq.Header.Set(csrfHeader, "wrong-csrf")
	mismatchResp, mErr := http.DefaultClient.Do(mismatchReq)
	mustNoErr(t, mErr, "mismatched CSRF upload")
	wantStatus(t, mismatchResp, http.StatusForbidden, "bad CSRF rejected on UI upload")

	resp := htmxPOST(t, ts, "/admin/ui/migration/imap", sess, csrf, url.Values{
		"email":    {"alice@acme.test"},
		"host":     {"imap.acme.test"},
		"port":     {"993"},
		"tls":      {"ssl"},
		"username": {"alice"},
		"password": {"pw"},
	})
	wantStatus(t, resp, http.StatusOK, "ui start imap migration")

	// System limits migration card requires SystemAdmin.
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/limits/migration", sess, csrf, url.Values{"max_upload_mb": {"128"}}), http.StatusForbidden, "domain admin save migration limits")
	d.roles = []directory.AdminRole{{Role: directory.AdminSystem}}
	sysSess, sysCSRF := loginCookies(t, ts)
	limPage := wantBody(t, authedGET(t, ts, "/admin/ui/limits", sysSess), http.StatusOK, "limits page renders migration settings")
	wantContains(t, limPage, "max_upload_mb", "limits page includes migration max upload field")
	saveResp := wantBody(t, htmxPOST(t, ts, "/admin/ui/limits/migration", sysSess, sysCSRF, url.Values{
		"max_upload_mb": {"256"}, "max_concurrent_jobs": {"3"}, "imap_batch_size": {"60"},
	}), http.StatusOK, "save migration limits")
	wantContains(t, saveResp, `value="256"`, "updated max upload reflected")
}

func TestPodMoveRESTAndUIValidationAndQueueing(t *testing.T) {
	d, fp := setupMigrationFakeDir(t)
	d.servers = []directory.Server{
		{ID: 0, Name: "pod-0", Hostname: "pod0.local", Enabled: true, IsDefault: true},
		{ID: 1, Name: "pod-1", Hostname: "pod1.local", InternalHTTPURL: "https://pod1.local:443", Enabled: true},
	}
	d.roles = []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}
	ts, _ := migrationServerWithWorker(t, d, fp)
	domSess, domCSRF := loginCookies(t, ts)

	// Domain admin cannot trigger pod moves (system-wide infrastructure op).
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/migrations/pod-move", domSess, domCSRF, `{"email":"alice@acme.test","target_node":1}`), http.StatusForbidden, "domain admin REST pod-move")
	wantStatus(t, htmxPOST(t, ts, "/admin/ui/migration/pod-move", domSess, domCSRF, url.Values{"email": {"alice@acme.test"}, "target_node": {"1"}}), http.StatusForbidden, "domain admin UI pod-move")

	d.roles = []directory.AdminRole{{Role: directory.AdminSystem}}
	sysSess, sysCSRF := loginCookies(t, ts)

	// Same homeserver node rejected with 400.
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/migrations/pod-move", sysSess, sysCSRF, `{"email":"alice@acme.test","target_node":0}`), http.StatusBadRequest, "same node pod-move")
	// Missing/disabled target node rejected with 400.
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/migrations/pod-move", sysSess, sysCSRF, `{"email":"alice@acme.test","target_node":9}`), http.StatusBadRequest, "unknown node pod-move")

	// Valid move queued -> 202 Accepted, second overlapping move -> 409 Conflict.
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/migrations/pod-move", sysSess, sysCSRF, `{"email":"alice@acme.test","target_node":1,"keep_source":true}`), http.StatusAccepted, "valid REST pod-move")
	wantStatus(t, authedReq(t, ts, http.MethodPost, "/admin/migrations/pod-move", sysSess, sysCSRF, `{"email":"alice@acme.test","target_node":1}`), http.StatusConflict, "duplicate active pod-move")

	migPage := wantBody(t, authedGET(t, ts, "/admin/ui/migration", sysSess), http.StatusOK, "migration UI includes pod-move card")
	wantContains(t, migPage, "/admin/ui/migration/pod-move", "pod move form action present")
	usrPage := wantBody(t, authedGET(t, ts, "/admin/ui/users/alice@acme.test", sysSess), http.StatusOK, "user detail includes pod-move card")
	wantContains(t, usrPage, "/admin/ui/migration/pod-move", "user detail pod move form present")
}
