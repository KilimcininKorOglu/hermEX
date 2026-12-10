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

	"hermex/internal/antivirus"
	"hermex/internal/avtest"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type calAttachDir struct {
	directory.StaticAccounts
	limits      directory.SizeLimits
	limitsFound bool
}

func (d *calAttachDir) GetSizeLimits() (directory.SizeLimits, bool, error) {
	return d.limits, d.limitsFound, nil
}
func (d *calAttachDir) GetDomainAVScan(string) (bool, bool, error)   { return true, false, nil }
func (d *calAttachDir) DomainID(string) (int64, bool, error)         { return 1, true, nil }
func (d *calAttachDir) DomainOrgAdminEmails(int64) ([]string, error) { return nil, nil }
func (d *calAttachDir) QuarantineMessage(directory.QuarantineEntry) (int64, error) {
	return 1, nil
}

func newCalAttachEnv(t *testing.T, limits directory.SizeLimits) (*Server, string, int64) {
	t.Helper()
	mbox := t.TempDir()
	st, err := objectstore.Open(mbox)
	mustNoErr(t, "open store", err)
	msg := &oxcmail.Message{Props: mapi.PropertyValues{
		{Tag: mapi.PrMessageClass, Value: "IPM.Appointment"},
		{Tag: mapi.PrSubject, Value: "Design Sync"},
	}}
	eid, err := st.CreateMessage(mapi.PrivateFIDCalendar, msg)
	mustNoErr(t, "create appointment", err)
	mustClose(t, st)

	dir := &calAttachDir{
		StaticAccounts: directory.StaticAccounts{"alice@hermex.test": {MailboxPath: mbox}},
		limits:         limits,
		limitsFound:    limits.DAVMaxAttachmentBytes > 0 || limits.DAVMaxAttachmentsPerResource > 0,
	}
	secret := []byte("cal-attach-test-secret")
	srv := NewServer(dir, dir, nil, "mail.hermex.test", secret, "", false)
	tok, err := mintToken(secret, sessionClaims{Email: "alice@hermex.test", Mailbox: mbox, Exp: time.Now().Add(time.Hour).Unix()})
	mustNoErr(t, "mint token", err)
	return srv, tok, eid
}

func doMultipartAttach(t *testing.T, srv *Server, path, tok, filename string, payload []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	mustNoErr(t, "create form file", err)
	if _, err := part.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func mustListAndDownloadCalAttach(t *testing.T, srv *Server, base, tok, managedID string) {
	t.Helper()
	listRec := doSieveReq(t, srv, http.MethodGet, base, tok, "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), managedID) {
		t.Fatalf("list = %d %s", listRec.Code, listRec.Body.String())
	}
	dlRec := doSieveReq(t, srv, http.MethodGet, base+"/"+managedID, tok, "")
	if dlRec.Code != http.StatusOK || dlRec.Header().Get("X-Content-Type-Options") != "nosniff" || dlRec.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("download headers = %d ct=%q nosniff=%q", dlRec.Code, dlRec.Header().Get("Content-Type"), dlRec.Header().Get("X-Content-Type-Options"))
	}
}

func TestWebmailCalendarAttachmentsLifecycleAndLimits(t *testing.T) {
	srv, tok, eid := newCalAttachEnv(t, directory.SizeLimits{
		DAVMaxAttachmentBytes:        512,
		DAVMaxAttachmentsPerResource: 1,
	})
	base := "/api/v1/calendar/events/" + itoa64(eid) + "/attachments"

	// Upload a PDF within size & count caps.
	up := doMultipartAttach(t, srv, base, tok, "agenda.pdf", []byte("%PDF-1.4\n%ok\n"))
	if up.Code != http.StatusCreated {
		t.Fatalf("upload status = %d: %s", up.Code, up.Body.String())
	}
	var created calendarAttachDTO
	mustNoErr(t, "decode uploaded dto", json.Unmarshal(up.Body.Bytes(), &created))
	if created.ManagedID == "" || created.Filename != "agenda.pdf" {
		t.Fatalf("unexpected created dto: %+v", created)
	}

	// Second upload hits count limit = 1.
	if overCnt := doMultipartAttach(t, srv, base, tok, "second.txt", []byte("hi")); overCnt.Code != http.StatusBadRequest {
		t.Fatalf("count cap status = %d, want 400", overCnt.Code)
	}

	mustListAndDownloadCalAttach(t, srv, base, tok, created.ManagedID)

	// Delete removes it cleanly, then size limit rejection is verified.
	if delRec := doSieveReq(t, srv, http.MethodDelete, base+"/"+created.ManagedID, tok, ""); delRec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", delRec.Code, delRec.Body.String())
	}
	if overBytes := doMultipartAttach(t, srv, base, tok, "huge.bin", bytes.Repeat([]byte("X"), 1024)); overBytes.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("size cap status = %d, want 413", overBytes.Code)
	}
}

func TestWebmailCalendarAttachmentClamAVRejection(t *testing.T) {
	srv, tok, eid := newCalAttachEnv(t, directory.SizeLimits{})
	sc, err := antivirus.New(avtest.Clamd(t, avtest.Infected))
	mustNoErr(t, "new scanner", err)
	quar := t.TempDir()
	mta.SetScanner(sc, srv.accounts.(*calAttachDir), func(int64) string { return quar + "/q.eml" }, "mail.hermex.test", nil)
	t.Cleanup(func() { mta.SetScanner(nil, nil, nil, "", nil) })

	rec := doMultipartAttach(t, srv, "/api/v1/calendar/events/"+itoa64(eid)+"/attachments", tok, "virus.bin", []byte("eicar"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("infected upload status = %d, want 400", rec.Code)
	}
}
