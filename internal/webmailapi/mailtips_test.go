package webmailapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func TestMailTipsEndpointAuthAndEvaluation(t *testing.T) {
	aliceDir, bobDir := t.TempDir(), t.TempDir()
	seedMailTipsOOF(t, bobDir, "Away now")
	accs := directory.StaticAccounts{
		"alice@hermex.test": {Password: "pw", MailboxPath: aliceDir},
		"bob@hermex.test":   {Password: "pw", MailboxPath: bobDir},
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv := NewServer(accs, accs, nil, "hermex.test", secret, "", false)
	h := srv.Handler()
	tok, err := mintToken(secret, sessionClaims{
		Email: "alice@hermex.test", Mailbox: aliceDir, Exp: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("mintToken: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookie, Value: tok}
	assertMailTipsAuthErrors(t, h, cookie)
	assertMailTipsEvalPayload(t, h, cookie)
}

func seedMailTipsOOF(t *testing.T, dir, reply string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetOOFSettings(objectstore.OOFSettings{Enabled: true, InternalReply: reply}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertMailTipsAuthErrors(t *testing.T, h http.Handler, cookie *http.Cookie) {
	t.Helper()
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/mail/mailtips", bytes.NewBufferString(`{"recipients":["bob@hermex.test"]}`))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", unauthRec.Code)
	}
	forged := httptest.NewRequest(http.MethodPost, "/api/v1/mail/mailtips", bytes.NewBufferString(`{"sending_as":"bob@hermex.test","recipients":["bob@hermex.test"]}`))
	forged.AddCookie(cookie)
	forgedRec := httptest.NewRecorder()
	h.ServeHTTP(forgedRec, forged)
	if forgedRec.Code != http.StatusForbidden {
		t.Fatalf("forged sending_as status = %d, want 403", forgedRec.Code)
	}
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/mail/mailtips", bytes.NewBufferString(`{"recipients":["bob@hermex.test"],"requested":["UnknownTip"]}`))
	badReq.AddCookie(cookie)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad requested token status = %d, want 400", badRec.Code)
	}
}

func assertMailTipsEvalPayload(t *testing.T, h http.Handler, cookie *http.Cookie) {
	t.Helper()
	okReq := httptest.NewRequest(http.MethodPost, "/api/v1/mail/mailtips", bytes.NewBufferString(`{"recipients":["bob@hermex.test","missing@hermex.test","ext@outside.example"]}`))
	okReq.AddCookie(cookie)
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid status = %d body=%s", okRec.Code, okRec.Body.String())
	}
	var resp mailTipsResponse
	if err := json.Unmarshal(okRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Items) != 3 {
		t.Fatalf("got %d items, want 3", len(resp.Items))
	}
	assertMailTipsResponseItems(t, resp)
}

func assertMailTipsResponseItems(t *testing.T, resp mailTipsResponse) {
	t.Helper()
	if resp.Items[0].OutOfOffice == nil || resp.Items[0].OutOfOffice.Message != "Away now" {
		t.Fatalf("bob OOF = %+v", resp.Items[0])
	}
	if resp.Items[1].InvalidRecipient == nil || !*resp.Items[1].InvalidRecipient {
		t.Fatalf("missing@hermex.test expected InvalidRecipient=true, got %+v", resp.Items[1])
	}
	if resp.Items[2].InvalidRecipient == nil || *resp.Items[2].InvalidRecipient || resp.Items[2].Scope == nil || *resp.Items[2].Scope != 4 {
		t.Fatalf("ext@outside.example unexpected: %+v", resp.Items[2])
	}
}
