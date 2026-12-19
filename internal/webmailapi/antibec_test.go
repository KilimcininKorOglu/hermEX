package webmailapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

func TestSecurityHeadersInFolderAndDetail(t *testing.T) {
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	extRaw := "From: \"Big Boss\" <scam@evil.test>\r\n" +
		"Subject: Wire Transfer\r\n" +
		"X-Hermex-External: true\r\n" +
		"X-Hermex-BEC-Alert: vip_impersonation\r\n" +
		"X-Hermex-BEC-Reason: Display name impersonates Big Boss\r\n" +
		"X-Hermex-BEC-Target: Big Boss\r\n" +
		"X-Hermex-BEC-Action: tag\r\n\r\n" +
		"Send funds now\r\n"
	extInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(extRaw), time.Unix(1700000010, 0), 0)
	if err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	intRaw := "From: alice@hermex.test\r\nSubject: Internal Note\r\n\r\nHi team\r\n"
	intInfo, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(intRaw), time.Unix(1700000020, 0), 0)
	if err != nil {
		mustClose(t, st)
		t.Fatal(err)
	}
	mustClose(t, st)

	secret := []byte("antibec-webmail-test-secret-0123")
	accounts := directory.StaticAccounts{"bob@hermex.test": {Password: "pw", MailboxPath: mbox}}
	srv := NewServer(accounts, accounts, nil, "mail.hermex.test", secret, "", false)
	token, err := mintToken(secret, sessionClaims{
		Email: "bob@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertFolderSecurityRows(t, srv, token, messageID("inbox", extInfo.UID), messageID("inbox", intInfo.UID))
	assertDetailSecurityFields(t, srv, token, messageID("inbox", extInfo.UID), messageID("inbox", intInfo.UID))
}

func assertFolderSecurityRows(t *testing.T, srv *Server, token, extID, intID string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mail/inbox", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET folder = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Emails []mailJSON `json:"emails"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode folder: %v", err)
	}
	byID := make(map[string]mailJSON, len(resp.Emails))
	for i := range resp.Emails {
		byID[resp.Emails[i].ID] = resp.Emails[i]
	}
	extRow := byID[extID]
	if !extRow.External || extRow.BECAlert != "vip_impersonation" || extRow.BECReason == "" {
		t.Fatalf("expected external+BEC row fields, got %+v", extRow)
	}
	intRow := byID[intID]
	if intRow.External || intRow.BECAlert != "" {
		t.Fatalf("internal row must not carry external/BEC flags, got %+v", intRow)
	}
}

func assertDetailSecurityFields(t *testing.T, srv *Server, token, extID, intID string) {
	t.Helper()
	ext := fetchDetailJSON(t, srv, token, extID)
	if !ext.External || ext.BECAlert != "vip_impersonation" || ext.BECTarget != "Big Boss" || ext.BECAction != "tag" || ext.BECReason == "" {
		t.Fatalf("external detail mismatch: %+v", ext)
	}
	intr := fetchDetailJSON(t, srv, token, intID)
	if intr.External || intr.BECAlert != "" || intr.BECTarget != "" {
		t.Fatalf("internal detail must not carry external/BEC flags: %+v", intr)
	}
}

func fetchDetailJSON(t *testing.T, srv *Server, token, id string) mailDetailJSON {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mail/message?id="+id, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail %s = %d: %s", id, rec.Code, rec.Body.String())
	}
	var out mailDetailJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	return out
}
