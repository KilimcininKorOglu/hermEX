package activesync

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/easpolicy"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/wbxml"
)

func syncAllAttachments(t *testing.T, ts *httptest.Server) []*wbxml.Node {
	t.Helper()
	postCommand(t, ts, "Sync", syncReq("0", ""))
	resp, root := postCommand(t, ts, "Sync", syncReq("1", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Sync status = %d, want 200", resp.StatusCode)
	}
	atts := respColl(t, root).Child(wbxml.ASCommands).Child(wbxml.ASAdd).
		Child(wbxml.ASData).Child(wbxml.ABAttachments)
	if atts == nil {
		t.Fatal("Sync returned no Attachments element")
	}
	var out []*wbxml.Node
	for _, c := range atts.Children {
		if c.Tag == wbxml.ABAttachment {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("Sync returned empty Attachments list")
	}
	return out
}

func packBase64Command(code byte, devID, devType string, params ...[]byte) string {
	buf := []byte{
		0x0E,       // protocol version 14.0
		code,       // command code ([MS-ASHTTP] 2.2.1.1.1.1.2)
		0x09, 0x04, // locale en-US
		byte(len(devID)),
	}
	buf = append(buf, devID...)
	buf = append(buf, 0x00, byte(len(devType)))
	buf = append(buf, devType...)
	for _, p := range params {
		buf = append(buf, p...)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func packedTLV(tag byte, val string) []byte {
	out := []byte{tag, byte(len(val))}
	return append(out, val...)
}

func seedMultiAttachmentInbox(t *testing.T, dir string, pdfBytes []byte) {
	t.Helper()
	raw := "From: boss@hermex.test\r\n" +
		"To: alice@hermex.test\r\n" +
		"Subject: Two attachments\r\n" +
		"Date: Mon, 15 Jun 2026 09:05:00 +0000\r\n" +
		"Message-ID: <att2@hermex.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"MBOUND\"\r\n" +
		"\r\n" +
		"--MBOUND\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Two attachments follow.\r\n" +
		"--MBOUND\r\n" +
		"Content-Type: text/plain; name=\"note.txt\"\r\n" +
		"Content-Disposition: attachment; filename=\"note.txt\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		"Zmlyc3Q=\r\n" +
		"--MBOUND\r\n" +
		"Content-Type: application/pdf; name=\"doc.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"doc.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n" +
		"\r\n" +
		base64.StdEncoding.EncodeToString(pdfBytes) + "\r\n" +
		"--MBOUND--\r\n"

	st, err := objectstore.Open(dir)
	mustNoErr(t, "open seeded store", err)
	when := time.Date(2026, 6, 15, 9, 5, 0, 0, time.UTC)
	_, err = st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), when, 0)
	mustNoErr(t, "close seeded store", st.Close())
	mustNoErr(t, "append multi-attachment message", err)
}

// TestGetAttachmentPlainQuery verifies that MS-ASCMD 2.2.1.7 GetAttachment over
// plain query parameters returns HTTP 200 with raw decoded attachment bytes,
// matching Content-Type, Content-Length, and X-Content-Type-Options: nosniff.
func TestGetAttachmentPlainQuery(t *testing.T) {
	ts, dir := seededServer(t)
	seedInboxAttachment(t, dir)
	ref := syncAllAttachments(t, ts)[0].ChildText(wbxml.ABFileReference)

	q := url.Values{
		"Cmd":            {"GetAttachment"},
		"User":           {testUser},
		"DeviceId":       {"dev1"},
		"DeviceType":     {"iPhone"},
		"AttachmentName": {ref},
	}
	resp, body := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?"+q.Encode(), "", true)
	wantEq(t, "status", resp.StatusCode, http.StatusOK)
	wantEq(t, "Content-Type", resp.Header.Get("Content-Type"), "text/plain")
	wantEq(t, "Content-Length", resp.Header.Get("Content-Length"), "11")
	wantEq(t, "X-Content-Type-Options", resp.Header.Get("X-Content-Type-Options"), "nosniff")
	wantEq(t, "body", body, "hello world")
}

// TestGetAttachmentBase64QueryAndMultiAttachment verifies MS-ASHTTP 2.2.1.1.1.1
// base64-packed command code 4 with AttachmentName TLV (Tag=0) and optional User
// TLV (Tag=8), fetching the second binary attachment verbatim.
func TestGetAttachmentBase64QueryAndMultiAttachment(t *testing.T) {
	ts, dir := seededServer(t)
	pdf := []byte("%PDF-1.4\r\n\x00\xff\xfe\x10binary-payload")
	seedMultiAttachmentInbox(t, dir, pdf)

	atts := syncAllAttachments(t, ts)
	if len(atts) < 2 {
		t.Fatalf("got %d attachments, want 2", len(atts))
	}
	ref := atts[1].ChildText(wbxml.ABFileReference)
	packed := packBase64Command(0x04, "dev1", "iPhone",
		packedTLV(8, testUser),
		packedTLV(0, ref),
	)

	resp, body := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?"+packed, "", true)
	wantEq(t, "status", resp.StatusCode, http.StatusOK)
	wantEq(t, "Content-Type", resp.Header.Get("Content-Type"), "application/pdf")
	wantEq(t, "Content-Length", resp.Header.Get("Content-Length"), strconv.Itoa(len(pdf)))
	if !bytes.Equal([]byte(body), pdf) {
		t.Errorf("binary attachment bytes = %x, want %x", []byte(body), pdf)
	}
}

// TestGetAttachmentMissingNameReturns400 verifies that GetAttachment without an
// AttachmentName parameter in either plain or base64 encoding returns 400 Bad Request.
func TestGetAttachmentMissingNameReturns400(t *testing.T) {
	ts, _ := seededServer(t)
	plainPath := "/Microsoft-Server-ActiveSync?Cmd=GetAttachment&User=" + testUser + "&DeviceId=dev1&DeviceType=iPhone"
	respPlain, bodyPlain := do(t, ts, http.MethodPost, plainPath, "", true)
	wantEq(t, "plain missing AttachmentName status", respPlain.StatusCode, http.StatusBadRequest)
	wantEq(t, "plain body", strings.TrimSpace(bodyPlain), "missing AttachmentName")

	b64Path := "/Microsoft-Server-ActiveSync?" + packBase64Command(0x04, "dev1", "iPhone")
	respB64, bodyB64 := do(t, ts, http.MethodPost, b64Path, "", true)
	wantEq(t, "base64 missing AttachmentName status", respB64.StatusCode, http.StatusBadRequest)
	wantEq(t, "base64 body", strings.TrimSpace(bodyB64), "missing AttachmentName")
}

// TestGetAttachmentMalformedBase64TLVReturns400 checks that truncated or
// length-overflowing MS-ASHTTP command-parameter TLVs are rejected with 400.
func TestGetAttachmentMalformedBase64TLVReturns400(t *testing.T) {
	ts := testServer(t)
	base := []byte{0x0E, 0x04, 0x09, 0x04, 0x04, 'd', 'e', 'v', '1', 0x00, 0x03, 'A', 'n', 'd'}
	cases := map[string][]byte{
		"dangling tag without length": append(append([]byte{}, base...), 0x00),
		"truncated value length":      append(append([]byte{}, base...), 0x00, 0x05, 'a', 'b'),
		"second TLV overflows":        append(append([]byte{}, base...), 0x08, 0x01, 'u', 0x00, 0x09, '1', ':'),
	}
	for name, pkt := range cases {
		enc := base64.StdEncoding.EncodeToString(pkt)
		if _, err := parseBase64Query(enc); err == nil {
			t.Errorf("%s: parseBase64Query succeeded, want error", name)
		}
		resp, _ := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?"+enc, "", true)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, resp.StatusCode)
		}
	}
}

// TestGetAttachmentInvalidAndDeletedReturns500 verifies MS-ASCMD 2.2.1.7:
// invalid, out-of-range, nonexistent, or deleted attachments return HTTP 500
// without leaking internal paths or Go errors.
func TestGetAttachmentInvalidAndDeletedReturns500(t *testing.T) {
	ts, dir := seededServer(t)
	seedInboxAttachment(t, dir)
	valid := syncAllAttachments(t, ts)[0].ChildText(wbxml.ABFileReference)
	coll, uid, _, ok := parseFileRef(valid)
	if !ok {
		t.Fatalf("parseFileRef(%q) failed", valid)
	}

	for _, badRef := range []string{
		"malformed",
		"inbox:" + uid + ":0",
		coll + ":abc:0",
		coll + ":4294967296:0",
		coll + ":" + uid + ":1",
		coll + ":" + uid + ":-1",
		coll + ":999999:0",
	} {
		q := url.Values{
			"Cmd":            {"GetAttachment"},
			"User":           {testUser},
			"DeviceId":       {"dev1"},
			"DeviceType":     {"iPhone"},
			"AttachmentName": {badRef},
		}
		resp, body := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?"+q.Encode(), "", true)
		if resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("ref %q status = %d, want 500", badRef, resp.StatusCode)
		}
		if strings.Contains(body, dir) {
			t.Errorf("ref %q leaked mailbox path %q in response %q", badRef, dir, body)
		}
	}

	folderID, err := strconv.ParseInt(coll, 10, 64)
	mustNoErr(t, "parse folderID", err)
	uid64, err := strconv.ParseUint(uid, 10, 32)
	mustNoErr(t, "parse uid", err)
	st, err := objectstore.OpenExisting(dir)
	mustNoErr(t, "open existing store", err)
	delErr := st.DeleteMessage(folderID, uint32(uid64))
	mustNoErr(t, "close store after delete", st.Close())
	mustNoErr(t, "delete attachment message", delErr)

	q := url.Values{
		"Cmd":            {"GetAttachment"},
		"User":           {testUser},
		"DeviceId":       {"dev1"},
		"DeviceType":     {"iPhone"},
		"AttachmentName": {valid},
	}
	resp, _ := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?"+q.Encode(), "", true)
	wantEq(t, "deleted attachment status", resp.StatusCode, http.StatusInternalServerError)
}

// TestGetAttachmentMissingMailboxNotCreated proves GetAttachment uses
// OpenExisting and never recreates a missing mailbox directory on disk.
func TestGetAttachmentMissingMailboxNotCreated(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "missing-mbox")
	accs := directory.StaticAccounts{testUser: {Password: testPass, MailboxPath: gone}}
	ts := httptest.NewServer(NewServer(accs, accs, "mail.hermex.test").Handler())
	t.Cleanup(ts.Close)

	resp, body := do(t, ts, http.MethodPost, "/Microsoft-Server-ActiveSync?Cmd=GetAttachment&User="+testUser+"&DeviceId=dev1&DeviceType=iPhone&AttachmentName=5:1:0", "", true)
	wantEq(t, "missing mailbox status", resp.StatusCode, http.StatusInternalServerError)
	if strings.Contains(body, gone) {
		t.Errorf("response %q leaked filesystem path %q", body, gone)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Errorf("GetAttachment created missing mailbox directory: %v", err)
	}
}

// TestGetAttachmentAuthAndProvisionGate confirms unauthenticated requests fail
// with 401 and unprovisioned devices under policy are gated with 449.
func TestGetAttachmentAuthAndProvisionGate(t *testing.T) {
	ts, dir := seededServer(t)
	seedInboxAttachment(t, dir)
	ref := syncAllAttachments(t, ts)[0].ChildText(wbxml.ABFileReference)

	q := url.Values{
		"Cmd":            {"GetAttachment"},
		"User":           {testUser},
		"DeviceId":       {"dev1"},
		"DeviceType":     {"iPhone"},
		"AttachmentName": {ref},
	}
	path := "/Microsoft-Server-ActiveSync?" + q.Encode()

	unauthResp, _ := do(t, ts, http.MethodPost, path, "", false)
	wantEq(t, "unauthenticated status", unauthResp.StatusCode, http.StatusUnauthorized)

	setOverride(t, dir, easpolicy.Policy{"DevicePasswordEnabled": 1, "MinDevicePasswordLength": 4})
	gatedResp, _ := do(t, ts, http.MethodPost, path, "", true)
	wantEq(t, "unprovisioned under policy status", gatedResp.StatusCode, 449)
}
