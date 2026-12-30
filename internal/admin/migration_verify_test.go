package admin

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
	"hermex/internal/pst"
)

func TestMigrationVerifyRESTSecurityAndPSTFlow(t *testing.T) {
	// Source: Shadow Parity REST contract (domain scope, LFI rejection of pst_path, exchange_ews rejection, PST multipart pass/drift).
	srv, fd, token := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	maildir := fd.knownUsers["alice@acme.test"].Maildir
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	eml := []byte("Message-ID: <adm-v1@acme.test>\r\nFrom: Alice <alice@acme.test>\r\nTo: bob@other.test\r\nSubject: Admin Verify\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\nBody.\r\n")
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), eml, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
		t.Fatal(err)
	}
	var pstBuf bytes.Buffer
	if _, err := pst.ExportMailbox(st, &pstBuf); err != nil {
		if cErr := st.Close(); cErr != nil {
			t.Logf("close store: %v", cErr)
		}
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	assertVerifyJSONRejected(t, srv, token, map[string]any{"target_email": "alice@acme.test", "source_kind": "pst", "pst_path": "/etc/passwd"}, http.StatusBadRequest)
	assertVerifyJSONRejected(t, srv, token, map[string]any{"target_email": "alice@acme.test", "source_kind": "exchange_ews"}, http.StatusBadRequest)

	roSrv, roDir, roTok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdminRO}})
	roDir.knownUsers = fd.knownUsers
	assertVerifyJSONRejected(t, roSrv, roTok, map[string]any{"target_email": "alice@acme.test", "source_kind": "pst"}, http.StatusForbidden)

	domSrv, domDir, domTok := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermDomainAdmin, Params: "2"}})
	domDir.knownUsers = fd.knownUsers
	assertVerifyJSONRejected(t, domSrv, domTok, map[string]any{"target_email": "alice@acme.test", "source_kind": "pst"}, http.StatusForbidden)

	verID := assertMultipartPSTVerifyPass(t, srv, token, pstBuf.Bytes())
	getRec := adminAPICall(srv, token, http.MethodGet, "/admin/migrations/verifications", nil)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), `"source_kind":"pst"`) {
		t.Fatalf("list verifications unexpected: code=%d body=%s", getRec.Code, getRec.Body.String())
	}
	delRec := adminAPICall(srv, token, http.MethodDelete, "/admin/migrations/verifications/"+jsonNumberString(verID), nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete verification = %d body=%s", delRec.Code, delRec.Body.String())
	}
}

func assertVerifyJSONRejected(t *testing.T, srv *Server, token string, payload map[string]any, wantCode int) {
	t.Helper()
	rec := adminAPICall(srv, token, http.MethodPost, "/admin/migrations/verify", payload)
	if rec.Code != wantCode {
		t.Fatalf("POST /admin/migrations/verify payload=%v got %d (%s), want %d", payload, rec.Code, rec.Body.String(), wantCode)
	}
}

func buildPSTVerifyMultipartReq(t *testing.T, token string, pstData []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"target_email":         "alice@acme.test",
		"source_kind":          "pst",
		"deep":                 "1",
		"size_tolerance_bytes": "512",
	} {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	part, err := mw.CreateFormFile("file", "alice.pst")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(pstData); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/migrations/verify", &body)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf-tok"})
	req.Header.Set(csrfHeader, "csrf-tok")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func assertMultipartPSTVerifyPass(t *testing.T, srv *Server, token string, pstData []byte) int64 {
	t.Helper()
	req := buildPSTVerifyMultipartReq(t, token, pstData)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("multipart PST verify = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Verification directory.MigrationVerification `json:"verification"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode verify response: %v (%s)", err, rec.Body.String())
	}
	if !resp.Verification.Passed || resp.Verification.MessagesMatched != 1 || resp.Verification.ID <= 0 {
		t.Fatalf("unexpected verification result: %+v", resp.Verification)
	}
	return resp.Verification.ID
}

func jsonNumberString(id int64) string {
	b, err := json.Marshal(id)
	if err != nil {
		return "0"
	}
	return string(b)
}

func TestMigrationVerifyListEmptyReturnsJSONArray(t *testing.T) {
	srv, _, token := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	rec := adminAPICall(srv, token, http.MethodGet, "/admin/migrations/verifications", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("expected [], got code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestMigrationVerifyLargeMultipartPSTPassesBoundBody(t *testing.T) {
	// Source: multipart PST verification uploads above maxRequestBody (1 MiB) must bypass boundBody and be capped by MaxUploadBytes.
	srv, fd, token := newCloudMigrationTestServer(t, []directory.Permission{{Name: directory.PermSystemAdmin}})
	maildir := fd.knownUsers["alice@acme.test"].Maildir
	st, err := objectstore.Open(maildir)
	if err != nil {
		t.Fatal(err)
	}
	largeBody := strings.Repeat("Large PST verification line.\r\n", 45000)
	eml := []byte("Message-ID: <large-v1@acme.test>\r\nFrom: Alice <alice@acme.test>\r\nTo: bob@other.test\r\nSubject: Large Verify\r\nDate: Wed, 01 Jan 2025 12:00:00 +0000\r\nContent-Type: text/plain\r\n\r\n" + largeBody)
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), eml, time.Unix(1735732800, 0).UTC(), 0); err != nil {
		closeTestVerifyStore(t, st)
		t.Fatal(err)
	}
	var pstBuf bytes.Buffer
	if _, err := pst.ExportMailbox(st, &pstBuf); err != nil {
		closeTestVerifyStore(t, st)
		t.Fatal(err)
	}
	closeTestVerifyStore(t, st)
	if pstBuf.Len() <= 1<<20 {
		t.Fatalf("expected test PST > 1 MiB, got %d bytes", pstBuf.Len())
	}
	assertMultipartPSTVerifyPass(t, srv, token, pstBuf.Bytes())
}

func closeTestVerifyStore(t *testing.T, st *objectstore.Store) {
	t.Helper()
	if err := st.Close(); err != nil {
		t.Logf("close store: %v", err)
	}
}
