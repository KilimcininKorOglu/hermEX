package mta

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
	"hermex/internal/objectstore"
)

type fakeCentralSigDir struct {
	tpls    []directory.CentralSignatureTemplate
	banners []directory.CampaignBanner
	profile map[string]string
	groups  []string
}

func (f fakeCentralSigDir) DomainScope(dom string) (int64, int64, bool, error) {
	if dom == "acme.test" {
		return 1, 10, true, nil
	}
	return 0, 0, false, nil
}
func (f fakeCentralSigDir) SenderProfile(string) (map[string]string, error) { return f.profile, nil }
func (f fakeCentralSigDir) UserGroupAddresses(string) ([]string, error)     { return f.groups, nil }
func (f fakeCentralSigDir) ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error) {
	return f.tpls, nil
}
func (f fakeCentralSigDir) ListActiveCampaignBanners(int64) ([]directory.CampaignBanner, error) {
	return f.banners, nil
}
func (f fakeCentralSigDir) IsLocalDomain(dom string) (bool, error) {
	return dom == "acme.test", nil
}

func seedTestPhotoStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("objectstore.Open: %v", err)
	}
	tinyPNG, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
	if err != nil {
		t.Fatalf("decode png: %v", err)
	}
	if err := st.SetUserPhoto(tinyPNG); err != nil {
		t.Fatalf("SetUserPhoto: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	return dir
}

func TestCentralSignatureDirectionAndPhotoHook(t *testing.T) {
	dir := seedTestPhotoStore(t)
	EnableCentralSignatures(fakeCentralSigDir{
		profile: map[string]string{"name": "Alice", "title": "Lead", "department": "Eng", "email": "alice@acme.test", "domain": "acme.test"},
		tpls: []directory.CentralSignatureTemplate{{
			ID: 1, Name: "Ext Only", ScopeType: directory.RuleScopeGlobal, Priority: 1, Enabled: true,
			Direction: directory.SignatureDirectionExternal, HTMLTemplate: "<p>{photo} {name} - {title}</p>",
		}},
		banners: []directory.CampaignBanner{{
			ID: 2, Name: "Q4", ScopeType: directory.RuleScopeGlobal, Priority: 1, Enabled: true,
			Direction: directory.SignatureDirectionExternal, Position: directory.BannerPosBelowSignature,
			HTMLTemplate: "<p>BannerQ4</p>",
		}},
	}, nil)
	t.Cleanup(func() { EnableCentralSignatures(nil, nil) })
	acc := directory.StaticAccounts{"alice@acme.test": {MailboxPath: dir}}
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n<html><body><p>Body</p></body></html>\r\n")
	inOut, extOut, err := applySubmissionCentralSignatures(acc, "alice@acme.test", []string{"bob@acme.test", "ext@remote.test"}, raw, raw, time.Now())
	if err != nil {
		t.Fatalf("applySubmissionCentralSignatures: %v", err)
	}
	if strings.Contains(string(inOut), "BannerQ4") {
		t.Fatalf("internal copy must not receive external banner: %s", string(inOut))
	}
	extParsed := hxmime.ParseStructure(extOut)
	if extParsed.Type != "multipart" || extParsed.Subtype != "related" || len(extParsed.Children) != 2 {
		t.Fatalf("expected multipart/related with 2 parts, got %s/%s (%d)", extParsed.Type, extParsed.Subtype, len(extParsed.Children))
	}
	extHTML, err := extParsed.Children[0].DecodedText()
	if err != nil {
		t.Fatalf("DecodedText external html: %v", err)
	}
	if !strings.Contains(extHTML, "BannerQ4") || !strings.Contains(extHTML, "cid:hermex-sig-photo-") {
		t.Fatalf("external copy missing banner or cid photo: %s", extHTML)
	}
	assertInboundUntouched(t, acc, raw)
}

func assertInboundUntouched(t *testing.T, acc directory.StaticAccounts, raw []byte) {
	t.Helper()
	var sc scoring
	sc.raw = raw
	inboundRelay, err := applySessionCentralSignatures(acc, "", "ext@remote.test", &sc, raw, true, true, time.Now())
	if err != nil || strings.Contains(string(inboundRelay), "BannerQ4") || strings.Contains(string(sc.raw), "BannerQ4") {
		t.Fatalf("unauthenticated inbound mail must never receive central signature")
	}
}
