package mapihttp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
)

func bindTestNspiCookies(t *testing.T, srv *Server) []*http.Cookie {
	t.Helper()
	bindBody := ext.NewPush(ext.FlagUTF16 | ext.FlagWCount | ext.FlagABK)
	bindBody.Uint32(0) // flags
	bindBody.Uint8(1)  // HasState
	bindBody.Raw(make([]byte, 36))
	bindBody.Uint32(0) // AuxiliaryBufferSize

	req := httptest.NewRequest(http.MethodPost, "/mapi/nspi", bytes.NewReader(bindBody.Bytes()))
	req.SetBasicAuth("alice@hermex.test", "SecretPass!1")
	req.Header.Set("X-RequestType", "Bind")
	req.Header.Set("X-RequestId", "req-bind-1")
	req.Header.Set("X-ClientInfo", "test-client")
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Bind status = %d", rec.Code)
	}
	return rec.Result().Cookies()
}

func TestHTTPNspiGetTemplateInfoAndModProps(t *testing.T) {
	auth := &basicOnlyAuth{user: "alice@hermex.test", pass: "SecretPass!1", path: t.TempDir()}
	srv := NewServer(auth, directory.StaticAccounts{"alice@hermex.test": {Password: "SecretPass!1", MailboxPath: auth.path}}, "mail.hermex.test", nil)
	cookies := bindTestNspiCookies(t, srv)

	// 1. GetTemplateInfo over /mapi/nspi
	tmplReq := ext.NewPush(ext.FlagUTF16 | ext.FlagWCount | ext.FlagABK)
	tmplReq.Uint32(1) // TI_TEMPLATE
	tmplReq.Uint32(0) // DT_MAILUSER
	tmplReq.Uint8(0)  // HasTemplateDn = false
	tmplReq.Uint32(1252)
	tmplReq.Uint32(1033)
	tmplReq.Uint32(0)

	req1 := httptest.NewRequest(http.MethodPost, "/mapi/nspi", bytes.NewReader(tmplReq.Bytes()))
	req1.SetBasicAuth("alice@hermex.test", "SecretPass!1")
	req1.Header.Set("X-RequestType", "GetTemplateInfo")
	req1.Header.Set("X-RequestId", "req-tmpl-1")
	req1.Header.Set("X-ClientInfo", "test-client")
	for i := range cookies {
		req1.AddCookie(cookies[i])
	}
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || rec1.Header().Get("X-ResponseCode") != "0" {
		t.Fatalf("GetTemplateInfo HTTP = (%d, rc=%q)", rec1.Code, rec1.Header().Get("X-ResponseCode"))
	}

	// 2. ModProps over /mapi/nspi (NULL pPropTags returns ecInvalidParam in payload, X-ResponseCode=0).
	modReq := ext.NewPush(ext.FlagUTF16 | ext.FlagWCount | ext.FlagABK)
	modReq.Uint32(0)
	modReq.Uint8(1)
	modReq.Raw(make([]byte, 36))
	modReq.Uint8(0) // HasPropsToRemove = false -> ecInvalidParam
	modReq.Uint8(0)
	modReq.Uint32(0)

	req2 := httptest.NewRequest(http.MethodPost, "/mapi/nspi", bytes.NewReader(modReq.Bytes()))
	req2.SetBasicAuth("alice@hermex.test", "SecretPass!1")
	req2.Header.Set("X-RequestType", "ModProps")
	req2.Header.Set("X-RequestId", "req-mod-1")
	req2.Header.Set("X-ClientInfo", "test-client")
	for i := range cookies {
		if cookies[i].Name == "sid" {
			req2.AddCookie(cookies[i])
		}
	}
	nextCookies := rec1.Result().Cookies()
	for i := range nextCookies {
		req2.AddCookie(nextCookies[i])
	}
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Header().Get("X-ResponseCode") != "0" {
		t.Fatalf("ModProps HTTP = (%d, rc=%q) PrTemplateData=%#x", rec2.Code, rec2.Header().Get("X-ResponseCode"), uint32(mapi.PrTemplateData))
	}
}
