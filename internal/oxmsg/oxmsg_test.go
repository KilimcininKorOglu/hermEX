package oxmsg

import (
	"bytes"
	"encoding/binary"
	"io"
	"mime/quotedprintable"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/cfb"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/oxcmail"
)

func TestOXMSGRoundTripStoreAndHostile(t *testing.T) {
	// Source: MS-OXMSG spec requiring Unicode property round-trip, recipients, file attachments,
	// named property mapping, embedded messages, ANSI String8 read, compressed RTF fallback,
	// objectstore dedup/dry-run, and rejection of non-CFBF payloads.
	rawEML := buildTestMIMEWithAttachment()
	msgBytes, err := ExportMessage(rawEML)
	if err != nil {
		t.Fatalf("ExportMessage: %v", err)
	}
	if !IsMSG(msgBytes) {
		t.Fatal("exported bytes missing CFBF signature")
	}
	assertOXMSGParseBack(t, msgBytes)
	assertOXMSGEmbeddedRoundTrip(t, rawEML)
	assertOXMSGNamedAndANSIAndRTF(t)
	assertOXMSGStoreBridge(t, msgBytes)
	if _, err := Parse([]byte("not a msg")); err == nil {
		t.Fatal("expected corrupt non-CFBF rejected")
	}
}

func buildTestMIMEWithAttachment() []byte {
	return []byte(
		"From: Alice Kaya <alice@hermesdns.com>\r\n" +
			"To: Bob Demir <bob@hermesdns.com>\r\n" +
			"Cc: Charlie <charlie@hermesdns.com>\r\n" +
			"Subject: =?UTF-8?Q?Merhaba_=C5=9Eeker?=\r\n" +
			"Date: Sun, 27 Dec 2026 10:00:00 +0000\r\n" +
			"Message-ID: <oxmsg-test-1@hermesdns.com>\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: multipart/mixed; boundary=MSG_BND\r\n\r\n" +
			"--MSG_BND\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
			"Test body with Turkish characters: gğşçıöü\r\n" +
			"--MSG_BND\r\n" +
			"Content-Type: text/plain; name=\"note.txt\"\r\n" +
			"Content-Disposition: attachment; filename=\"note.txt\"\r\n\r\n" +
			"Attachment payload 123\r\n" +
			"--MSG_BND--\r\n",
	)
}

func assertOXMSGParseBack(t *testing.T, msgBytes []byte) {
	t.Helper()
	parsed, err := Parse(msgBytes)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	subj, sOK := parsed.Props.GetAnyCharset(mapi.PrSubject)
	if !sOK || subj != "Merhaba Şeker" {
		t.Fatalf("subject mismatch: ok=%t got %q", sOK, subj)
	}
	if len(parsed.Recipients) < 2 {
		t.Fatalf("expected >=2 recipients, got %d", len(parsed.Recipients))
	}
	if len(parsed.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(parsed.Attachments))
	}
	eml, err := ParseToEML(msgBytes)
	if err != nil {
		t.Fatalf("ParseToEML: %v", err)
	}
	assertOXMSGRoundTripEML(t, eml)
}

func assertOXMSGRoundTripEML(t *testing.T, eml []byte) {
	t.Helper()
	emlText := string(eml)
	partIdx := strings.Index(emlText, "Test body with Turkish characters:")
	if partIdx < 0 {
		t.Fatalf("round-trip EML missing plain text body:\n%s", eml)
	}
	endIdx := strings.Index(emlText[partIdx:], "\r\n--")
	bodySlice := emlText[partIdx:]
	if endIdx > 0 {
		bodySlice = emlText[partIdx : partIdx+endIdx]
	}
	decodedQP, qpErr := io.ReadAll(quotedprintable.NewReader(strings.NewReader(bodySlice)))
	if qpErr != nil {
		t.Fatalf("decode quoted-printable: %v", qpErr)
	}
	if !strings.Contains(emlText, "QXR0YWNobWVudCBwYXlsb2FkIDEyMw==") ||
		!strings.Contains(emlText, "oxmsg-test-1@hermesdns.com") ||
		!strings.Contains(string(decodedQP), "gğşçıöü") {
		t.Fatalf("round-trip EML missing body/attachment/id:\n%s", eml)
	}
}

func assertOXMSGEmbeddedRoundTrip(t *testing.T, innerEML []byte) {
	t.Helper()
	outer := &oxcmail.Message{}
	outer.Props.Set(mapi.PrSubject, "Outer Wrapper")
	outer.Props.Set(mapi.PrInternetMessageID, "<outer-wrapper@hermesdns.com>")
	att := oxcmail.Attachment{}
	att.Props.Set(mapi.PrAttachMethod, int32(attachEmbeddedMsg))
	att.Props.Set(mapi.PrAttachLongFilename, "nested.msg")
	att.Props.Set(mapi.PrAttachDataBin, innerEML)
	outer.Attachments = append(outer.Attachments, att)
	buf, err := Marshal(outer)
	if err != nil {
		t.Fatalf("Marshal embedded: %v", err)
	}
	parsed, err := Parse(buf)
	if err != nil {
		t.Fatalf("Parse embedded: %v", err)
	}
	if len(parsed.Attachments) != 1 {
		t.Fatalf("embedded attachment missing: %+v", parsed.Attachments)
	}
	mVal, mOK := parsed.Attachments[0].Props.Get(mapi.PrAttachMethod)
	if !mOK || mVal != int32(attachEmbeddedMsg) {
		t.Fatalf("embedded method mismatch: ok=%t val=%#v", mOK, mVal)
	}
	rawVal, ok := parsed.Attachments[0].Props.Get(mapi.PrAttachDataBin)
	if !ok {
		t.Fatal("embedded attachment missing PrAttachDataBin")
	}
	rawBytes, isBytes := rawVal.([]byte)
	if !isBytes || !bytes.Contains(rawBytes, []byte("oxmsg-test-1@hermesdns.com")) {
		t.Fatalf("embedded payload mismatch: %q", rawVal)
	}
}

func assertOXMSGNamedAndANSIAndRTF(t *testing.T) {
	t.Helper()
	// Named property round-trip.
	src := &oxcmail.Message{}
	src.Props.Set(mapi.PrSubject, "Named Test")
	nProp := mapi.PropertyName{Kind: mapi.MnidString, GUID: mapi.PsPublicStrings, Name: "CustomTag"}
	src.Props.Set(mapi.MakeTag(0x8000, mapi.PtUnicode), "CustomVal")
	buf, err := MarshalWithNamedProps(src, []mapi.PropertyName{nProp})
	if err != nil {
		t.Fatalf("MarshalWithNamedProps: %v", err)
	}
	parsed, err := ParseWithNamedProps(buf)
	if err != nil {
		t.Fatalf("ParseWithNamedProps: %v", err)
	}
	if parsed.NamedProps[0x8000].Name != "CustomTag" {
		t.Fatalf("named prop mismatch: %+v", parsed.NamedProps)
	}
	// ANSI String8 + uncompressed MELA RTF fallback.
	assertOXMSGAnsiRTF(t)
}

func assertOXMSGAnsiRTF(t *testing.T) {
	t.Helper()
	root := &cfb.Entry{Name: "Root Entry", IsStorage: true}
	rtfText := []byte(`{\rtf1\ansi Hello from RTF}`)
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(rtfText)+12))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(rtfText)))
	binary.LittleEndian.PutUint32(hdr[8:12], rtfMagicUncompressed)
	rtfStream := make([]byte, 0, len(hdr)+len(rtfText))
	rtfStream = append(rtfStream, hdr[:]...)
	rtfStream = append(rtfStream, rtfText...)

	var props []byte
	props = append(props, make([]byte, topLevelHeaderLen)...)
	props = append(props, makeVarEntry(mapi.MakeTag(0x0037, mapi.PtString8), 6)...)
	props = append(props, makeVarEntry(prRtfCompressed, uint32(len(rtfStream)))...)
	root.AddChild(&cfb.Entry{Name: propsStreamName, Data: props})
	root.AddChild(&cfb.Entry{Name: "__substg1.0_0037001E", Data: []byte("ANSI\x00")})
	root.AddChild(&cfb.Entry{Name: "__substg1.0_10090102", Data: rtfStream})
	raw, err := cfb.Write(root)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	body, bOK := msg.Props.GetAnyCharset(mapi.PrBody)
	if bodyStr, ok := body.(string); !bOK || !ok || !strings.Contains(bodyStr, "Hello from RTF") {
		t.Fatalf("expected RTF body fallback, got ok=%t %#v", bOK, body)
	}
}

func assertOXMSGStoreBridge(t *testing.T, msgBytes []byte) {
	t.Helper()
	st, err := objectstore.Open(filepath.Join(t.TempDir(), "mb"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close: %v", cErr)
		}
	})
	dry, err := ImportStoreMessage(st, int64(mapi.PrivateFIDInbox), msgBytes, ImportOptions{DryRun: true})
	if err != nil || dry.Copied != 1 {
		t.Fatalf("dry run = (%+v, %v)", dry, err)
	}
	first, err := ImportStoreMessage(st, int64(mapi.PrivateFIDInbox), msgBytes, ImportOptions{})
	if err != nil || first.Copied != 1 {
		t.Fatalf("first import = (%+v, %v)", first, err)
	}
	dup, err := ImportStoreMessage(st, int64(mapi.PrivateFIDInbox), msgBytes, ImportOptions{})
	if err != nil || dup.Skipped != 1 {
		t.Fatalf("dup import = (%+v, %v)", dup, err)
	}
	assertOXMSGStoreExport(t, st)
}

func assertOXMSGStoreExport(t *testing.T, st *objectstore.Store) {
	t.Helper()
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("expected 1 message in inbox, got %d err=%v", len(msgs), err)
	}
	exported, err := ExportStoreMessage(st, int64(mapi.PrivateFIDInbox), msgs[0].UID)
	if err != nil || !IsMSG(exported) {
		t.Fatalf("ExportStoreMessage failed: len=%d err=%v", len(exported), err)
	}
	if _, err := ExportStoreMessage(st, int64(mapi.PrivateFIDInbox), 999999); err == nil {
		t.Fatal("expected missing UID error")
	}
}
