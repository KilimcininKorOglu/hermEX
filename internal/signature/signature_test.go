package signature

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	hxmime "hermex/internal/mime"
)

type fakeSigDir struct {
	domID   int64
	orgID   int64
	found   bool
	profile map[string]string
	groups  []string
	tpls    []directory.CentralSignatureTemplate
	banners []directory.CampaignBanner
}

func (f fakeSigDir) DomainScope(string) (int64, int64, bool, error) {
	return f.domID, f.orgID, f.found, nil
}
func (f fakeSigDir) SenderProfile(string) (map[string]string, error) { return f.profile, nil }
func (f fakeSigDir) UserGroupAddresses(string) ([]string, error)     { return f.groups, nil }
func (f fakeSigDir) ListActiveCentralSignatureTemplates() ([]directory.CentralSignatureTemplate, error) {
	return f.tpls, nil
}
func (f fakeSigDir) ListActiveCampaignBanners(int64) ([]directory.CampaignBanner, error) {
	return f.banners, nil
}
func (f fakeSigDir) IsLocalDomain(dom string) (bool, error) {
	return dom == "acme.test", nil
}

// mustDecodeTestPNG returns a 1x1 valid PNG payload for CID embedding tests.
func mustDecodeTestPNG(t *testing.T) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
	if err != nil {
		t.Fatalf("decode test png: %v", err)
	}
	return b
}

func sampleSigDir() fakeSigDir {
	return fakeSigDir{
		domID: 1, orgID: 10, found: true,
		profile: map[string]string{
			"name":       "Alice <Lead>",
			"title":      "Engineering Lead",
			"department": "Engineering",
			"office":     "Floor 4",
			"phone":      "+905551234567",
			"email":      "alice@acme.test",
			"domain":     "acme.test",
		},
		groups: []string{"eng@acme.test"},
		tpls: []directory.CentralSignatureTemplate{
			{
				ID: 1, Name: "Global Default", ScopeType: directory.RuleScopeGlobal, Priority: 50, Enabled: true,
				Direction: directory.SignatureDirectionAll, HTMLTemplate: "<p>Global</p>",
			},
			{
				ID: 2, Name: "Eng Sig", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 10, Enabled: true,
				Direction: directory.SignatureDirectionExternal, Departments: []string{"Engineering"},
				Groups: []string{"eng@acme.test"}, SuppressPersonal: true,
				HTMLTemplate: `<p>{photo} {name} | {title} | {department} | {office} | {phone}</p>`,
			},
		},
		banners: []directory.CampaignBanner{
			{
				ID: 5, Name: "Top Alert", ScopeType: directory.RuleScopeGlobal, Priority: 1, Enabled: true,
				Direction: directory.SignatureDirectionExternal, Position: directory.BannerPosTopOfMessage,
				HTMLTemplate: "<p>Summit 2027</p>",
			},
			{
				ID: 6, Name: "Bottom Promo", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 2, Enabled: true,
				Direction: directory.SignatureDirectionExternal, Position: directory.BannerPosBelowSignature,
				LinkURL: "https://acme.test/launch", AltText: "Launch",
			},
		},
	}
}

func TestResolvePriorityPreviewAndCIDInjection(t *testing.T) {
	dir := sampleSigDir()
	now := time.Now()
	tinyPNG := mustDecodeTestPNG(t)
	assertPreviewOutput(t, dir, now, tinyPNG)
	match, err := Resolve(dir, "alice@acme.test", directory.SignatureDirectionExternal, now)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	raw := []byte("From: alice@acme.test\r\nTo: ext@remote.test\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n<html><body><p>Hello</p></body></html>\r\n")
	applied := Apply(raw, "alice@acme.test", match, tinyPNG)
	if applied.Outcome != OutcomeApplied || !applied.HasPhoto {
		t.Fatalf("Apply = (%s, photo=%t)", applied.Outcome, applied.HasPhoto)
	}
	assertRelatedCIDAndOrder(t, applied.Raw)
	assertReplyDeduplication(t, applied.Raw, match, tinyPNG)
}

func assertPreviewOutput(t *testing.T, dir fakeSigDir, now time.Time, tinyPNG []byte) {
	t.Helper()
	prev, err := Preview(dir, "alice@acme.test", directory.SignatureDirectionExternal, now, tinyPNG)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if !prev.Matched || prev.TemplateID != 2 || !prev.SuppressPersonal || !prev.HasPhoto {
		t.Fatalf("unexpected preview meta: %+v", prev)
	}
	if !strings.Contains(prev.SignatureHTML, "Alice &lt;Lead&gt;") || !strings.Contains(prev.SignatureHTML, "data:image/png;base64,") {
		t.Fatalf("preview escaping or data URI missing: %s", prev.SignatureHTML)
	}
}

func assertRelatedCIDAndOrder(t *testing.T, raw []byte) {
	t.Helper()
	p := hxmime.ParseStructure(raw)
	if p.Type != "multipart" || p.Subtype != "related" || len(p.Children) != 2 {
		t.Fatalf("expected multipart/related with 2 children, got %s/%s (%d)", p.Type, p.Subtype, len(p.Children))
	}
	htmlBody, err := p.Children[0].DecodedText()
	if err != nil {
		t.Fatalf("DecodedText html: %v", err)
	}
	assertOrderedHTMLBlocks(t, htmlBody)
	if p.Children[1].Header().Get("Content-ID") == "" || p.Children[1].Type != "image" {
		t.Fatalf("missing inline image Content-ID: %s/%s", p.Children[1].Type, p.Children[1].Subtype)
	}
}

func assertOrderedHTMLBlocks(t *testing.T, htmlBody string) {
	t.Helper()
	topIdx := strings.Index(htmlBody, "Summit 2027")
	msgIdx := strings.Index(htmlBody, "<p>Hello</p>")
	sigIdx := strings.Index(htmlBody, "Alice &lt;Lead&gt;")
	botIdx := strings.Index(htmlBody, "https://acme.test/launch")
	if topIdx < 0 || topIdx >= msgIdx || msgIdx >= sigIdx || sigIdx >= botIdx {
		t.Fatalf("unexpected block ordering in %s", htmlBody)
	}
	if !strings.Contains(htmlBody, "cid:hermex-sig-photo-") {
		t.Fatalf("missing cid img src in %s", htmlBody)
	}
}

func assertReplyDeduplication(t *testing.T, firstRaw []byte, match MatchResult, tinyPNG []byte) {
	t.Helper()
	dup := Apply(firstRaw, "alice@acme.test", match, tinyPNG)
	if dup.Outcome != OutcomeSkippedDup || !bytes.Equal(dup.Raw, firstRaw) {
		t.Fatalf("same sender reply should skip dup, got %s", dup.Outcome)
	}
	other := Apply(firstRaw, "bob@acme.test", match, nil)
	if other.Outcome != OutcomeApplied {
		t.Fatalf("different sender reply should apply own signature, got %s", other.Outcome)
	}
}

func TestApplyProtectedAndSystemMessages(t *testing.T) {
	match := MatchResult{
		Template: &directory.CentralSignatureTemplate{
			ID: 9, Name: "Strict", FallbackAction: directory.SignatureFallbackReject,
			HTMLTemplate: "<p>Sig</p>",
		},
		Direction: directory.SignatureDirectionExternal,
	}
	enc := []byte("From: a@acme.test\r\nTo: b@ext.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b--\r\n")
	if r := Apply(enc, "a@acme.test", match, nil); r.Outcome != OutcomeRejected {
		t.Fatalf("expected OutcomeRejected, got %s", r.Outcome)
	}
	match.Template.FallbackAction = directory.SignatureFallbackWrap
	if r := Apply(enc, "a@acme.test", match, nil); r.Outcome != OutcomeWrapped {
		t.Fatalf("expected OutcomeWrapped, got %s", r.Outcome)
	}
	auto := []byte("From: a@acme.test\r\nAuto-Submitted: auto-replied\r\nContent-Type: text/plain\r\n\r\nOOO\r\n")
	if r := Apply(auto, "a@acme.test", match, nil); r.Outcome != OutcomeSkippedSystem {
		t.Fatalf("expected OutcomeSkippedSystem, got %s", r.Outcome)
	}
}
