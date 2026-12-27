package webmailapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hermex/internal/oxmsg"
)

func TestWebmailMSGExportAndImport(t *testing.T) {
	// Source: MS-OXMSG spec + Webmail API contract requiring single-message .msg export
	// (valid CFBF header, content type, disposition), auto-detected and explicit .msg import,
	// and rejection of unauthenticated callers, unsupported formats, and corrupt non-CFBF payloads.
	srv, token, box := webmailArchiveTestEnv(t)
	seedWebmailArchiveMsg(t, box, "MSG-Webmail-Subject")

	assertMSGUnauthRejected(t, srv)
	msgBytes := assertMSGExportRoundTrip(t, srv, token)
	assertMSGImportFlows(t, srv, token, msgBytes)
}

func assertMSGUnauthRejected(t *testing.T, srv *Server) {
	t.Helper()
	recExp := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recExp, httptest.NewRequest(http.MethodGet, "/api/v1/mail/export?id=inbox:1&format=msg", nil))
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("unauth export-msg status = %d, want 401", recExp.Code)
	}
	recBadFmt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadFmt, httptest.NewRequest(http.MethodGet, "/api/v1/mail/export?id=inbox:1&format=tar", nil))
	if recBadFmt.Code != http.StatusUnauthorized {
		t.Fatalf("unauth export bad format status = %d, want 401", recBadFmt.Code)
	}
	recImp := httptest.NewRecorder()
	reqImp := httptest.NewRequest(http.MethodPost, "/api/v1/mail/import", strings.NewReader(`{"file":"AAAA","format":"msg"}`))
	reqImp.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(recImp, reqImp)
	if recImp.Code != http.StatusUnauthorized {
		t.Fatalf("unauth import-msg status = %d, want 401", recImp.Code)
	}
}

func assertMSGExportRoundTrip(t *testing.T, srv *Server, token string) []byte {
	t.Helper()
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export?id=inbox:1&format=tar", nil)
	badReq.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad format export status = %d, want 400", badRec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/mail/export?id=inbox:1&format=msg", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export format=msg status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.ms-outlook" {
		t.Fatalf("export Content-Type = %q, want application/vnd.ms-outlook", ct)
	}
	if !oxmsg.IsMSG(rec.Body.Bytes()) {
		t.Fatal("exported payload missing CFBF header")
	}
	eml, err := oxmsg.ParseToEML(rec.Body.Bytes())
	if err != nil || !bytes.Contains(eml, []byte("MSG-Webmail-Subject")) {
		t.Fatalf("ParseToEML failed: err=%v eml=%s", err, eml)
	}
	return rec.Body.Bytes()
}

func assertMSGImportFlows(t *testing.T, srv *Server, token string, msgBytes []byte) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString(msgBytes)
	postImport := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mail/import", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Auto-detected .msg without explicit format.
	autoRec := postImport(`{"file":"` + b64 + `","folder":"inbox"}`)
	if autoRec.Code != http.StatusOK {
		t.Fatalf("auto import-msg status = %d body=%s", autoRec.Code, autoRec.Body.String())
	}
	var autoOut struct {
		UID    uint32 `json:"uid"`
		Format string `json:"format"`
	}
	if err := json.Unmarshal(autoRec.Body.Bytes(), &autoOut); err != nil || autoOut.Format != "msg" || autoOut.UID == 0 {
		t.Fatalf("auto import-msg body=%s err=%v", autoRec.Body.String(), err)
	}

	// Explicit format="msg".
	expRec := postImport(`{"file":"` + b64 + `","folder":"inbox","format":"msg"}`)
	if expRec.Code != http.StatusOK {
		t.Fatalf("explicit import-msg status = %d body=%s", expRec.Code, expRec.Body.String())
	}

	// Corrupt payload with format="msg" rejected.
	badPayload := base64.StdEncoding.EncodeToString([]byte("not a valid cfbf"))
	if rec := postImport(`{"file":"` + badPayload + `","format":"msg"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("corrupt import-msg status = %d, want 400", rec.Code)
	}

	// Unsupported format rejected.
	if rec := postImport(`{"file":"` + b64 + `","format":"exe"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unsupported format status = %d, want 400", rec.Code)
	}
}
