package webmailapi

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func webmailArchiveTestEnv(t *testing.T) (*Server, string, string) {
	t.Helper()
	box := freshMailbox(t)
	accounts := directory.StaticAccounts{"alice@hermex.test": {Password: "pw", MailboxPath: box}}
	secret := []byte("webmail-migration-test-secret")
	srv := NewServer(accounts, accounts, nil, "mail.hermex.test", secret, "", false)
	token, err := mintToken(secret, sessionClaims{
		Email: "alice@hermex.test", Mailbox: box, Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, token, box
}

func seedWebmailArchiveMsg(t *testing.T, box, subject string) {
	t.Helper()
	st, err := objectstore.OpenExisting(box)
	if err != nil {
		t.Fatalf("OpenExisting(%s): %v", box, err)
	}
	raw := []byte("From: sender@hermex.test\r\nTo: alice@hermex.test\r\nSubject: " + subject + "\r\nMessage-ID: <" + subject + "@hermex.test>\r\n\r\nWebmail body.\r\n")
	msg, err := oxcmail.Import(raw, st.ExportOptions())
	if err != nil {
		closeTestWebmailStore(t, st)
		t.Fatalf("oxcmail.Import: %v", err)
	}
	_, impErr := st.ImportMAPIMessage(int64(mapi.PrivateFIDInbox), msg, time.Now(), objectstore.FlagSeen)
	closeTestWebmailStore(t, st)
	if impErr != nil {
		t.Fatalf("ImportMAPIMessage: %v", impErr)
	}
}

func closeTestWebmailStore(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
}

func archiveMultipartReq(t *testing.T, path, token, field, filename string, payload []byte, extra map[string]string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range extra {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField %s: %v", k, err)
		}
	}
	part, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(payload); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	return req
}

func TestWebmailArchiveExportOwnMailboxAndSharedRefusal(t *testing.T) {
	srv, token, box := webmailArchiveTestEnv(t)
	seedWebmailArchiveMsg(t, box, "Webmail-Archive-Subject")

	// Unauthenticated requests are rejected with 401.
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=mbox", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth export-archive = %d, want 401", unauthRec.Code)
	}

	// Shared/other owner query parameters must be refused (own mailbox only).
	for _, q := range []string{"?format=mbox&owner=bob@hermex.test", "?format=mbox&mbox=bob@hermex.test"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive"+q, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("export-archive %s = %d, want 403", q, rec.Code)
		}
	}

	// Invalid format refused.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=tar", nil)
	badReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad format export-archive = %d, want 400", badRec.Code)
	}

	// MBOX export contains seeded subject.
	mboxReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=mbox", nil)
	mboxReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	mboxRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mboxRec, mboxReq)
	if mboxRec.Code != http.StatusOK || !strings.Contains(mboxRec.Body.String(), "Webmail-Archive-Subject") {
		t.Fatalf("mbox export = %d body=%s", mboxRec.Code, mboxRec.Body.String())
	}

	// PST export starts with MS-PST !BDN magic.
	pstReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=pst", nil)
	pstReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	pstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pstRec, pstReq)
	if pstRec.Code != http.StatusOK || pstRec.Body.Len() < 4 || pstRec.Body.String()[:4] != "!BDN" {
		t.Fatalf("pst export = %d len=%d", pstRec.Code, pstRec.Body.Len())
	}
}

func TestWebmailArchiveImportAuthLimitAndRoundtrip(t *testing.T) {
	srv, token, box := webmailArchiveTestEnv(t)
	seedWebmailArchiveMsg(t, box, "Roundtrip-Subject")

	mboxReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=mbox", nil)
	mboxReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	mboxRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mboxRec, mboxReq)
	if mboxRec.Code != http.StatusOK {
		t.Fatalf("export mbox failed: %d", mboxRec.Code)
	}
	mboxData := mboxRec.Body.Bytes()

	pstReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export-archive?format=pst", nil)
	pstReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	pstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pstRec, pstReq)
	if pstRec.Code != http.StatusOK {
		t.Fatalf("export pst failed: %d", pstRec.Code)
	}
	pstData := pstRec.Body.Bytes()

	t.Cleanup(func() {
		SetMaxRequestBody(0)
		SetMaxMigrationUpload(0)
	})
	SetMaxMigrationUpload(4096)

	// Unauth large upload gets 401 before body cap check.
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, archiveMultipartReq(t, "/api/v1/mail/import-archive", "", "file", "big.mbox", bytes.Repeat([]byte("A"), 8192), map[string]string{"format": "mbox"}))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth large import = %d, want 401", unauthRec.Code)
	}

	// Authed upload past SetMaxMigrationUpload returns 413.
	overRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(overRec, archiveMultipartReq(t, "/api/v1/mail/import-archive", token, "file", "big.mbox", bytes.Repeat([]byte("A"), 8192), map[string]string{"format": "mbox"}))
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized import = %d, want 413 body=%s", overRec.Code, overRec.Body.String())
	}

	// Small maxRequestBody must NOT cap /api/v1/mail/import-archive when SetMaxMigrationUpload is larger.
	SetMaxRequestBody(256)
	SetMaxMigrationUpload(4 << 20)
	verifyWebmailArchiveImports(t, srv, token, box, mboxData, pstData)
}

func verifyWebmailArchiveImports(t *testing.T, srv *Server, token, box string, mboxData, pstData []byte) {
	t.Helper()
	verifySharedArchiveRefusal(t, srv, token, mboxData)

	dedupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dedupRec, archiveMultipartReq(t, "/api/v1/mail/import-archive", token, "file", "a.mbox", mboxData, map[string]string{"format": "mbox"}))
	if dedupRec.Code != http.StatusOK || !strings.Contains(dedupRec.Body.String(), `"skipped":1`) {
		t.Fatalf("dedup mbox import = %d body=%s", dedupRec.Code, dedupRec.Body.String())
	}

	pstRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pstRec, archiveMultipartReq(t, "/api/v1/mail/import-archive", token, "file", "a.pst", pstData, map[string]string{"format": "pst", "skip_dedup": "1"}))
	var res struct {
		Copied int64 `json:"copied"`
	}
	if pstRec.Code != http.StatusOK || json.Unmarshal(pstRec.Body.Bytes(), &res) != nil || res.Copied != 1 {
		t.Fatalf("pst import = %d body=%s", pstRec.Code, pstRec.Body.String())
	}

	st, err := objectstore.OpenExisting(box)
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	msgs, lErr := st.ListMessages(int64(mapi.PrivateFIDInbox))
	closeTestWebmailStore(t, st)
	if lErr != nil || len(msgs) != 2 {
		t.Fatalf("inbox messages = %d err=%v, want 2", len(msgs), lErr)
	}
}

func verifySharedArchiveRefusal(t *testing.T, srv *Server, token string, mboxData []byte) {
	t.Helper()
	for _, q := range []string{"?owner=bob@hermex.test", "?mbox=bob@hermex.test"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, archiveMultipartReq(t, "/api/v1/mail/import-archive"+q, token, "file", "a.mbox", mboxData, map[string]string{"format": "mbox"}))
		if rec.Code != http.StatusForbidden {
			t.Errorf("shared import %s = %d, want 403", q, rec.Code)
		}
	}
}
