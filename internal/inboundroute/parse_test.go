package inboundroute

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseMessageMultipartAndQuoteStrip(t *testing.T) {
	attData := []byte("invoice-pdf-bytes")
	sum := sha256.Sum256(attData)
	raw := strings.Join([]string{
		"From: =?UTF-8?Q?Ay=C5=9Fe_Kaya?= <ayse@example.com>",
		"To: support+ticket@acme.test",
		"Subject: =?UTF-8?B?RmF0dXJhIElOVi00Mg==?=",
		"Message-ID: <m1@example.com>",
		"MIME-Version: 1.0",
		"Content-Type: multipart/mixed; boundary=\"bnd\"",
		"",
		"--bnd",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Merhaba, ekte fatura mevcut.",
		"",
		"20 Aralik tarihinde Support yazdi:",
		"> Eski mesaj satiri",
		"",
		"-- ",
		"Imza blogu",
		"--bnd",
		"Content-Type: application/pdf; name=\"=?UTF-8?Q?..=2F..=2Fevil=0D=0Ainv.pdf?=\"",
		"Content-Disposition: attachment; filename=\"=?UTF-8?Q?..=2F..=2Fevil=0D=0Ainv.pdf?=\"",
		"Content-Transfer-Encoding: base64",
		"",
		base64.StdEncoding.EncodeToString(attData),
		"--bnd--",
		"",
	}, "\r\n")

	pm, err := ParseMessage([]byte(raw), "support+ticket@acme.test", "ayse@example.com")
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	assertParsedCoreFields(t, pm, hex.EncodeToString(sum[:]))
}

func assertParsedCoreFields(t *testing.T, pm ParsedMessage, wantSHA string) {
	t.Helper()
	if pm.SubaddressTag != "ticket" {
		t.Fatalf("subaddress_tag = %q, want ticket", pm.SubaddressTag)
	}
	if pm.Subject != "Fatura INV-42" {
		t.Fatalf("subject = %q, want 'Fatura INV-42'", pm.Subject)
	}
	if !strings.Contains(pm.CleanText, "Merhaba, ekte fatura mevcut.") {
		t.Fatalf("clean_text missing body: %q", pm.CleanText)
	}
	if strings.Contains(pm.CleanText, "Eski mesaj") || strings.Contains(pm.CleanText, "Imza blogu") {
		t.Fatalf("clean_text leaked quote or signature: %q", pm.CleanText)
	}
	if len(pm.Attachments) != 1 {
		t.Fatalf("attachments len = %d, want 1", len(pm.Attachments))
	}
	att := pm.Attachments[0]
	if att.Filename != "evilinv.pdf" {
		t.Fatalf("sanitized filename = %q, want evilinv.pdf", att.Filename)
	}
	if att.SHA256 != wantSHA {
		t.Fatalf("sha256 = %q, want %q", att.SHA256, wantSHA)
	}
}

func TestStripReplyQuotesVariantsAndHTMLFallback(t *testing.T) {
	raw := strings.Join([]string{
		"From: Bob <bob@example.com>",
		"To: support@acme.test",
		"Subject: HTML only",
		"MIME-Version: 1.0",
		"Content-Type: text/html; charset=utf-8",
		"",
		"<p>Actual question</p><p>On Mon, 1 Jan 2026 Bob wrote:</p><blockquote>old text</blockquote>",
	}, "\r\n")
	pm, err := ParseMessage([]byte(raw), "support@acme.test", "bob@example.com")
	if err != nil {
		t.Fatalf("ParseMessage html: %v", err)
	}
	if pm.CleanText != "Actual question" {
		t.Fatalf("clean_text = %q, want 'Actual question'", pm.CleanText)
	}
	outlook := "Line 1\n\nFrom: Alice\nSent: Monday\nTo: Bob\nSubject: Re: Hi\nOld body"
	if got := StripReplyQuotes(outlook); got != "Line 1" {
		t.Fatalf("outlook strip = %q, want 'Line 1'", got)
	}
	if got := SanitizeFilename("../.."); got != "attachment.bin" {
		t.Fatalf("sanitize traversal = %q, want attachment.bin", got)
	}
}
