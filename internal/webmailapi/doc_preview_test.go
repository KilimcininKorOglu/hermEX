package webmailapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/docpreview"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

type fakeDocPreviewAccounts struct {
	directory.StaticAccounts
	settings directory.DocumentPreviewSettings
	found    bool
}

func (f *fakeDocPreviewAccounts) Authenticate(user, password string) (string, bool) {
	if password == "" {
		return "", false
	}
	return f.Resolve(user)
}

func (f *fakeDocPreviewAccounts) Privileges(string) (directory.ServicePrivileges, bool) {
	return directory.ServicePrivileges{Web: true}, true
}

func (f *fakeDocPreviewAccounts) GetDocumentPreviewSettings() (directory.DocumentPreviewSettings, bool, error) {
	return f.settings, f.found, nil
}

func makeTestAttachment(filename, contentType string, data []byte) oxcmail.Attachment {
	var p mapi.PropertyValues
	p.Set(mapi.PrAttachMethod, int32(mapi.AttachByValue))
	p.Set(mapi.PrAttachDataBin, data)
	if contentType != "" {
		p.Set(mapi.PrAttachMimeTag, contentType)
	}
	if filename != "" {
		p.Set(mapi.PrAttachLongFilename, filename)
	}
	return oxcmail.Attachment{Props: p}
}

func seedDocPreviewMail(t *testing.T, dir string, fid int64, subject, mid, inReplyTo string, atts []oxcmail.Attachment) uint32 {
	t.Helper()
	st, err := objectstore.Open(dir)
	mustNoErr(t, "open store", err)
	defer closeStore(st)
	msg := &oxcmail.Message{
		Props:       mapi.PropertyValues{},
		Attachments: atts,
	}
	msg.Props.Set(mapi.PrBody, "See attached files.")
	msg.Props.Set(mapi.PrSubject, subject)
	msg.Props.Set(mapi.PrSenderEmailAddress, "alice@acme.test")
	msg.Props.Set(mapi.PrInternetMessageID, mid)
	if inReplyTo != "" {
		msg.Props.Set(mapi.PrInReplyToID, inReplyTo)
		msg.Props.Set(mapi.PrInternetReferences, inReplyTo)
	}
	msg.Props.Set(mapi.PrClientSubmitTime, mapi.UnixToNTTime(time.Now().UTC()))
	raw, err := oxcmail.Export(msg, oxcmail.Options{})
	mustNoErr(t, "export message", err)
	info, err := st.AppendMessage(fid, raw, time.Now().UTC(), 0)
	mustNoErr(t, "append message", err)
	return info.UID
}

func buildTestZipBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		fw, err := zw.Create(name)
		mustNoErr(t, "zip create", err)
		n, err := fw.Write([]byte(body))
		mustNoErr(t, "zip write", err)
		if n != len(body) {
			t.Fatalf("short zip write for %s: %d != %d", name, n, len(body))
		}
	}
	mustNoErr(t, "zip close", zw.Close())
	return buf.Bytes()
}

func TestDocumentPreviewGalleryAndSignedOnlyOffice(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	stB, err := objectstore.Open(bobDir)
	mustNoErr(t, "open bob", err)
	mustNoErr(t, "close bob", stB.Close())

	docx := buildTestZipBytes(t, map[string]string{
		"word/document.xml": `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello Docx</w:t></w:r></w:p></w:body></w:document>`,
	})
	uid1 := seedDocPreviewMail(t, aliceDir, int64(mapi.PrivateFIDInbox), "Q4 Specs", "<m1@acme.test>", "", []oxcmail.Attachment{
		makeTestAttachment("spec.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docx),
		makeTestAttachment("main.go", "text/plain", []byte("package main\nfunc main() {}\n")),
	})
	uid2 := seedDocPreviewMail(t, aliceDir, int64(mapi.PrivateFIDSentItems), "Re: Q4 Specs", "<m2@acme.test>", "<m1@acme.test>", []oxcmail.Attachment{
		makeTestAttachment("spec.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", docx),
		makeTestAttachment("invite.ics", "text/calendar", []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:u1\r\nSUMMARY:Review\r\nDTSTART:20261221T090000Z\r\nDTEND:20261221T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")),
	})
	id1 := messageID("inbox", uid1)
	id2 := messageID("sent", uid2)

	acc := &fakeDocPreviewAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceDir},
			"bob@acme.test":   {MailboxPath: bobDir},
		},
		settings: directory.DocumentPreviewSettings{
			Enabled: true, MaxFileBytes: 5 << 20, MaxCodeLines: 500,
			AllowPDF: true, AllowOffice: true, AllowEML: true,
			AllowCalendarContact: true, AllowCode: true, AllowImages: true,
			OnlyOfficeEnabled: true, OnlyOfficeURL: "https://docs.acme.test",
			OnlyOfficeJWTSecret: "oo-secret", OnlyOfficePublicBaseURL: "https://mail.acme.test",
		},
		found: true,
	}
	secret := []byte("webmail-docpreview-secret-32-byte")
	srv := NewServer(acc, acc, nil, "mail.acme.test", secret, "", false)

	assertPreviewAndSignedFetch(t, srv, secret, aliceDir, id1)
	assertGalleryAndMultiZip(t, srv, secret, aliceDir, id1, id2)
	assertPreviewPolicyAndIDOR(t, srv, secret, acc, bobDir, id1)
}

func assertPreviewAndSignedFetch(t *testing.T, srv *Server, secret []byte, aliceDir, id1 string) {
	t.Helper()
	rec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodGet, "/api/v1/mail/attachment/preview?id="+id1+"&index=0", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview docx status=%d body=%s", rec.Code, rec.Body.String())
	}
	var res docpreview.Result
	mustNoErr(t, "decode preview", json.Unmarshal(rec.Body.Bytes(), &res))
	if !res.Previewable || res.Kind != docpreview.KindDocx || !strings.Contains(res.SandboxHTML, "Hello Docx") || res.OnlyOffice == nil {
		t.Fatalf("unexpected preview result: ok=%t kind=%s oo=%v", res.Previewable, res.Kind, res.OnlyOffice)
	}
	docMap, ok := res.OnlyOffice.Config["document"].(map[string]any)
	if !ok {
		t.Fatalf("missing document map in onlyoffice config")
	}
	fetchURL, ok := docMap["url"].(string)
	if !ok || !strings.Contains(fetchURL, "/api/v1/mail/attachment/signed/") {
		t.Fatalf("unexpected signed fetch url: %q", fetchURL)
	}
	tok := fetchURL[strings.LastIndex(fetchURL, "/")+1:]
	assertSignedFetchTokenGate(t, srv, tok)
}

func assertSignedFetchTokenGate(t *testing.T, srv *Server, tok string) {
	t.Helper()
	// Unauthenticated request with valid token succeeds.
	fReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/attachment/signed/"+tok, nil)
	fRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fRec, fReq)
	if fRec.Code != http.StatusOK || fRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("signed fetch status=%d ct=%s", fRec.Code, fRec.Header().Get("X-Content-Type-Options"))
	}
	// Tampered token fails closed.
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/mail/attachment/signed/"+tok+"x", nil)
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("tampered signed fetch status=%d, want 403", badRec.Code)
	}
}

func assertGalleryAndMultiZip(t *testing.T, srv *Server, secret []byte, aliceDir, id1, id2 string) {
	t.Helper()
	gRec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodGet, "/api/v1/mail/conversation-attachments?id="+id1, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("gallery status=%d body=%s", gRec.Code, gRec.Body.String())
	}
	var out struct {
		Total int                     `json:"total"`
		Items []galleryAttachmentJSON `json:"items"`
	}
	mustNoErr(t, "decode gallery", json.Unmarshal(gRec.Body.Bytes(), &out))
	if out.Total != 4 {
		t.Fatalf("gallery total=%d, want 4 across inbox+sent", out.Total)
	}
	zipPayload, err := json.Marshal(galleryZipReq{Items: []galleryZipItemReq{
		{MessageID: id1, Index: 0},
		{MessageID: id2, Index: 0},
		{MessageID: id2, Index: 1},
	}})
	mustNoErr(t, "marshal zip req", err)
	zRec := mergeCookieReq(t, srv, secret, "alice@acme.test", aliceDir, http.MethodPost, "/api/v1/mail/conversation-attachments/zip", zipPayload)
	if zRec.Code != http.StatusOK {
		t.Fatalf("gallery zip status=%d body=%s", zRec.Code, zRec.Body.String())
	}
	zr, err := zip.NewReader(bytes.NewReader(zRec.Body.Bytes()), int64(zRec.Body.Len()))
	mustNoErr(t, "read zip", err)
	if len(zr.File) != 3 || zr.File[0].Name == zr.File[1].Name {
		t.Fatalf("expected 3 deduplicated zip entries, got %+v", len(zr.File))
	}
}

func assertPreviewPolicyAndIDOR(t *testing.T, srv *Server, secret []byte, acc *fakeDocPreviewAccounts, bobDir, id1 string) {
	t.Helper()
	// Bob cannot read Alice's attachment ID.
	bRec := mergeCookieReq(t, srv, secret, "bob@acme.test", bobDir, http.MethodGet, "/api/v1/mail/attachment/preview?id="+id1+"&index=0", nil)
	if bRec.Code != http.StatusNotFound && bRec.Code != http.StatusForbidden {
		t.Fatalf("cross-user preview status=%d", bRec.Code)
	}
	// Disabled format returns 403.
	acc.settings.AllowCode = false
	dRec := mergeCookieReq(t, srv, secret, "alice@acme.test", acc.StaticAccounts["alice@acme.test"].MailboxPath, http.MethodGet, "/api/v1/mail/attachment/preview?id="+id1+"&index=1", nil)
	if dRec.Code != http.StatusForbidden {
		t.Fatalf("disabled code preview status=%d, want 403", dRec.Code)
	}
}
