package irm

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

type stubProvider struct {
	cfg  directory.IRMSettings
	tpls []directory.IRMTemplate
}

func (p stubProvider) GetIRMSettings() (directory.IRMSettings, bool, error) {
	return p.cfg, true, nil
}

func (p stubProvider) ListEnabledIRMTemplates() ([]directory.IRMTemplate, error) {
	return p.tpls, nil
}

func (p stubProvider) GetIRMTemplateByUUID(uuid string) (directory.IRMTemplate, bool, error) {
	for i := range p.tpls {
		if strings.EqualFold(p.tpls[i].TemplateUUID, uuid) {
			return p.tpls[i], true, nil
		}
	}
	return directory.IRMTemplate{}, false, nil
}

func doNotForwardTemplate() directory.IRMTemplate {
	return directory.IRMTemplate{
		TemplateUUID:     directory.BuiltinDoNotForwardUUID,
		Name:             "Do Not Forward",
		ReplyAllowed:     true,
		ReplyAllAllowed:  true,
		WatermarkEnabled: true,
		IsBuiltin:        true,
		Enabled:          true,
	}
}

func newTestIRMProvider() (stubProvider, directory.IRMTemplate, time.Time) {
	cfg := directory.DefaultIRMSettings()
	cfg.Enabled = true
	cfg.WatermarkText = "{email} | {template} | {date}"
	tpl := doNotForwardTemplate()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	return stubProvider{cfg: cfg, tpls: []directory.IRMTemplate{tpl}}, tpl, now
}

func TestResolveLicenseOwner(t *testing.T) {
	prov, tpl, now := newTestIRMProvider()
	ownerLic, ok := ResolveLicense(prov, Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test"}, "ALICE@acme.test", now)
	if !ok || !ownerLic.IsOwner || !ownerLic.ForwardAllowed || !ownerLic.ExportAllowed {
		t.Fatalf("owner must hold full rights, got ok=%t lic=%+v", ok, ownerLic)
	}
}

func TestResolveLicenseRecipient(t *testing.T) {
	prov, tpl, now := newTestIRMProvider()
	rcptLic, ok := ResolveLicense(prov, Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test", ExpiresAt: now.Add(time.Hour)}, "bob@acme.test", now)
	if !ok || rcptLic.IsOwner || rcptLic.ForwardAllowed {
		t.Fatalf("unexpected recipient restrictions: ok=%t lic=%+v", ok, rcptLic)
	}
	if !rcptLic.ReplyAllowed || !rcptLic.WatermarkEnabled {
		t.Fatalf("expected reply and watermark enabled: %+v", rcptLic)
	}
	if !strings.Contains(rcptLic.WatermarkText, "bob@acme.test") || !strings.Contains(rcptLic.WatermarkText, "2026-12-21") {
		t.Fatalf("unexpected watermark text: %q", rcptLic.WatermarkText)
	}
}

func TestResolveLicenseExpiry(t *testing.T) {
	prov, tpl, now := newTestIRMProvider()
	expLic, ok := ResolveLicense(prov, Metadata{TemplateUUID: tpl.TemplateUUID, Owner: "alice@acme.test", ExpiresAt: now.Add(-time.Minute)}, "bob@acme.test", now)
	if !ok || !expLic.Expired || expLic.ReplyAllowed || expLic.ExtractAllowed {
		t.Fatalf("expired recipient license must revoke rights: %+v", expLic)
	}
}

func TestCheckResponseRecipientsAndHeaders(t *testing.T) {
	lic := License{
		Protected:       true,
		TemplateID:      directory.BuiltinDoNotForwardUUID,
		ReplyAllowed:    true,
		ReplyAllAllowed: true,
		ForwardAllowed:  false,
	}
	if err := CheckResponseRecipients(lic, true, "alice@acme.test", []string{"bob@acme.test"}, []string{"evil@ext.test"}); !errors.Is(err, ErrIRMProhibited) {
		t.Fatalf("forward must be denied, got %v", err)
	}
	if err := CheckResponseRecipients(lic, false, "alice@acme.test", []string{"bob@acme.test"}, []string{"alice@acme.test"}); err != nil {
		t.Fatalf("reply to sender must pass, got %v", err)
	}
	if err := CheckResponseRecipients(lic, false, "alice@acme.test", []string{"bob@acme.test"}, []string{"alice@acme.test", "evil@ext.test"}); !errors.Is(err, ErrIRMProhibited) {
		t.Fatalf("reply with injected recipient must be denied, got %v", err)
	}
	forged := []byte("X-Hermex-IRM-Owner: spoof@evil.test\r\nFrom: bob@acme.test\r\n\r\nHello\r\n")
	stamped := StampMIMEHeaders(forged, doNotForwardTemplate(), "alice@acme.test", time.Time{})
	meta := ExtractFromHeaders(stamped)
	if meta.Owner != "alice@acme.test" || meta.TemplateUUID != directory.BuiltinDoNotForwardUUID {
		t.Fatalf("spoofed header not replaced: %+v", meta)
	}
}

func TestUseLicenseRoundTripAndPlaceholder(t *testing.T) {
	lic := License{
		Protected:    true,
		TemplateID:   directory.BuiltinDoNotForwardUUID,
		TemplateName: "Do Not Forward",
		ContentOwner: "alice@acme.test",
		ReplyAllowed: true,
	}
	encoded, err := EncodeUseLicenseProperty(lic)
	if err != nil || len(encoded) != 1 {
		t.Fatalf("EncodeUseLicenseProperty failed: len=%d err=%v", len(encoded), err)
	}
	xmlText, err := DecodeUseLicenseXML(encoded[0])
	if err != nil || !strings.Contains(xmlText, "Do Not Forward") || !strings.Contains(xmlText, "alice@acme.test") {
		t.Fatalf("DecodeUseLicenseXML unexpected: %q err=%v", xmlText, err)
	}
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Secret\r\n\r\nTop secret body\r\n")
	ph := BuildProtectedPlaceholderMIME(raw, lic)
	if strings.Contains(string(ph), "Top secret body") || !strings.Contains(string(ph), "Subject: Secret") {
		t.Fatalf("placeholder leaked body or dropped header:\n%s", string(ph))
	}
}

func TestDecodeUseLicenseXMLRejectsBombAndOversizedHeader(t *testing.T) {
	var bomb bytes.Buffer
	zw := zlib.NewWriter(&bomb)
	payload := make([]byte, 2<<20)
	if _, err := zw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUseLicenseXML(bomb.Bytes()); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected limit error for zlib bomb, got %v", err)
	}

	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], 0xFFFFFFFF)
	var crafted bytes.Buffer
	zw2 := zlib.NewWriter(&crafted)
	if _, err := zw2.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	if err := zw2.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeUseLicenseXML(crafted.Bytes()); err == nil {
		t.Fatal("expected error for oversized WCHAR count header")
	}
}
