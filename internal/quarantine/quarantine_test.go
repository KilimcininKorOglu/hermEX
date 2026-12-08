package quarantine

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"strings"
	"testing"
	"time"
)

func TestBuildEncryptedZipRoundTrip(t *testing.T) {
	payload := []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
	if _, err := BuildEncryptedZip("eicar.eml", payload, "short"); err == nil {
		t.Fatal("expected short password rejection")
	}
	zipBytes, err := BuildEncryptedZip("../nested\\evil:name.eml", payload, "SafePass123!")
	if err != nil {
		t.Fatalf("BuildEncryptedZip: %v", err)
	}
	name, got := decryptTestZip(t, zipBytes, "SafePass123!")
	if name != "evil_name.eml" {
		t.Fatalf("sanitized entry name = %q, want evil_name.eml", name)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("decrypted payload mismatch: got %q, want %q", got, payload)
	}
}

func decryptTestZip(t *testing.T, zipData []byte, password string) (string, []byte) {
	t.Helper()
	if len(zipData) < 30 || binary.LittleEndian.Uint32(zipData[0:4]) != zipLocalHeaderSig {
		t.Fatal("invalid local file header signature")
	}
	flags := binary.LittleEndian.Uint16(zipData[6:8])
	if flags&zipFlagEncrypted == 0 {
		t.Fatal("encrypted flag bit 0 not set")
	}
	wantCRC := binary.LittleEndian.Uint32(zipData[14:18])
	compSize := binary.LittleEndian.Uint32(zipData[18:22])
	nameLen := int(binary.LittleEndian.Uint16(zipData[26:28]))
	extraLen := int(binary.LittleEndian.Uint16(zipData[28:30]))
	name := string(zipData[30 : 30+nameLen])
	start := 30 + nameLen + extraLen
	enc := zipData[start : start+int(compSize)]
	zc := newZipCrypto(password)
	decHdr := make([]byte, 12)
	for i := range 12 {
		decHdr[i] = enc[i] ^ zc.keyByte()
		zc.updateKeys(decHdr[i])
	}
	if decHdr[11] != byte(wantCRC>>24) {
		t.Fatalf("password check byte mismatch: got 0x%02x want 0x%02x", decHdr[11], byte(wantCRC>>24))
	}
	comp := make([]byte, len(enc)-12)
	for i, c := range enc[12:] {
		p := c ^ zc.keyByte()
		zc.updateKeys(p)
		comp[i] = p
	}
	r := flate.NewReader(bytes.NewReader(comp))
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("flate read: %v", err)
	}
	if crc32.ChecksumIEEE(raw) != wantCRC {
		t.Fatal("uncompressed CRC32 mismatch")
	}
	return name, raw
}

func TestInspectRawStripsActiveHTMLAndFindsAttachments(t *testing.T) {
	raw := []byte("From: Attacker <evil@bad.example>\r\n" +
		"Subject: Urgent\r\n" +
		"Message-ID: <m1@bad.example>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		"<html><body><script>alert(1)</script><p>Verify account now</p></body></html>\r\n" +
		"--b1\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"../../payload.exe\"\r\n\r\nMZ\r\n--b1--\r\n")

	p := InspectRaw(raw)
	if p.MessageID != "<m1@bad.example>" {
		t.Fatalf("MessageID = %q", p.MessageID)
	}
	if len(p.Attachments) != 1 || p.Attachments[0].Filename != "payload.exe" {
		t.Fatalf("Attachments = %+v", p.Attachments)
	}
	if strings.Contains(p.BodyText, "<script") || strings.Contains(p.BodyText, "alert(1)") {
		t.Fatalf("BodyText leaked script tags: %q", p.BodyText)
	}
	if !strings.Contains(p.BodyText, "Verify account now") {
		t.Fatalf("BodyText missing stripped text: %q", p.BodyText)
	}
}

func TestBuildARFRFC5965(t *testing.T) {
	raw, err := BuildARF(ARFInput{
		ReportID:      12,
		ReportType:    "phishing",
		Reporter:      "alice@acme.test",
		TargetMailbox: "secops@acme.test",
		Hostname:      "mail.acme.test",
		OriginalFrom:  "spoof@phish.example\r\nBcc: bad",
		OriginalTo:    "alice@acme.test",
		Subject:       "Verify password",
		SHA256:        "abc123",
		Comment:       "Looks suspicious",
		OriginalRaw:   []byte("From: spoof@phish.example\r\nSubject: Verify password\r\n\r\nhi\r\n"),
		ReportedAt:    time.Unix(1700000000, 0).UTC(),
	})
	if err != nil {
		t.Fatalf("BuildARF: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		"Content-Type: multipart/report; report-type=feedback-report;",
		"Auto-Submitted: auto-generated",
		"Content-Type: message/feedback-report",
		"Feedback-Type: fraud",
		"User-Agent: hermEX-Webmail/1.0",
		"Version: 1",
		"Reported-Domain: phish.example",
		"Content-Type: message/rfc822",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("ARF missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "\r\nBcc: bad\r\n") {
		t.Fatal("ARF failed to flatten header injection in OriginalFrom")
	}
}

func TestInspectRawAndPrimaryAttachmentNameBareLF(t *testing.T) {
	raw := []byte("From: a@b.c\nTo: a@b.c\nSubject: Bare LF test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"barelf123\"\n\n" +
		"--barelf123\nContent-Type: text/plain; charset=\"utf-8\"\nContent-Transfer-Encoding: 7bit\n\nE2E benign text wrapper\n\n" +
		"--barelf123\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"eicar-test.txt\"\nMIME-Version: 1.0\n\nWDVPIVAlQEFQ\n\n--barelf123--\n")
	if got := PrimaryAttachmentName(raw); got != "eicar-test.txt" {
		t.Fatalf("PrimaryAttachmentName = %q, want %q", got, "eicar-test.txt")
	}
	p := InspectRaw(raw)
	if p.SizeBytes != int64(len(raw)) {
		t.Fatalf("SizeBytes = %d, want %d", p.SizeBytes, len(raw))
	}
	if p.BodyText != "E2E benign text wrapper" {
		t.Fatalf("BodyText = %q, want %q", p.BodyText, "E2E benign text wrapper")
	}
}
