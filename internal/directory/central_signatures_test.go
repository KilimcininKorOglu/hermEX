package directory

import (
	"slices"
	"testing"
	"time"
)

func TestCentralSignatureTemplateCRUDAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	domID, orgID, found, err := d.DomainScope("acme.test")
	if err != nil || !found || orgID < 0 {
		t.Fatalf("DomainScope = (id=%d found=%t err=%v)", domID, found, err)
	}
	assertCentralSigValidationRejectsBadInput(t, domID)
	tpl := CentralSignatureTemplate{
		Name:             "Engineering Sig",
		ScopeType:        RuleScopeDomain,
		ScopeID:          domID,
		Priority:         10,
		Enabled:          true,
		Direction:        SignatureDirectionExternal,
		Departments:      []string{"Engineering"},
		Groups:           []string{"ENG@acme.test"},
		Senders:          []string{"ALICE@acme.test"},
		HTMLTemplate:     "<p>{name} {title} {phone} {photo}</p>",
		TextTemplate:     "{name} {title} {phone}",
		SuppressPersonal: true,
		FallbackAction:   SignatureFallbackWrap,
	}
	id, err := d.CreateCentralSignatureTemplate(tpl)
	mustNoErr(t, "CreateCentralSignatureTemplate", err)
	got, ok, err := d.GetCentralSignatureTemplate(id)
	mustNoErr(t, "GetCentralSignatureTemplate", err)
	if !ok || !got.SuppressPersonal || got.Groups[0] != "eng@acme.test" || got.Senders[0] != "alice@acme.test" {
		t.Fatalf("unexpected template: ok=%t got=%+v", ok, got)
	}
	assertCentralSigUpdateAndDelete(t, d, got, domID)
}

func assertCentralSigValidationRejectsBadInput(t *testing.T, domID int64) {
	t.Helper()
	bad := []CentralSignatureTemplate{
		{Name: "", ScopeType: RuleScopeGlobal, HTMLTemplate: "<p>x</p>"},
		{Name: "BadScope", ScopeType: RuleScopeDomain, ScopeID: 0, HTMLTemplate: "<p>x</p>"},
		{Name: "BadDir", ScopeType: RuleScopeGlobal, Direction: "sideways", HTMLTemplate: "<p>x</p>"},
		{Name: "BadFallback", ScopeType: RuleScopeGlobal, FallbackAction: "drop", HTMLTemplate: "<p>x</p>"},
		{Name: "EmptyBody", ScopeType: RuleScopeDomain, ScopeID: domID},
	}
	for i := range bad {
		norm := NormalizeCentralSignatureTemplate(bad[i])
		if err := ValidateCentralSignatureTemplate(norm); err == nil {
			t.Fatalf("case %d expected validation error, got nil for %+v", i, norm)
		}
	}
}

func assertCentralSigUpdateAndDelete(t *testing.T, d *SQLDirectory, got CentralSignatureTemplate, domID int64) {
	t.Helper()
	got.Name = "Updated Engineering Sig"
	got.Enabled = false
	updated, err := d.UpdateCentralSignatureTemplate(got)
	mustNoErr(t, "UpdateCentralSignatureTemplate", err)
	wantEq(t, "updated", updated, true)
	active, err := d.ListActiveCentralSignatureTemplates()
	mustNoErr(t, "ListActiveCentralSignatureTemplates", err)
	wantEq(t, "active count after disable", len(active), 0)
	scoped, err := d.ListCentralSignatureTemplatesForScopes(false, nil, []int64{domID})
	mustNoErr(t, "ListCentralSignatureTemplatesForScopes", err)
	if len(scoped) != 1 || scoped[0].Name != "Updated Engineering Sig" {
		t.Fatalf("scoped list = %+v", scoped)
	}
	deleted, err := d.DeleteCentralSignatureTemplate(got.ID)
	mustNoErr(t, "DeleteCentralSignatureTemplate", err)
	wantEq(t, "deleted", deleted, true)
}

func TestCampaignBannerScheduleAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	assertBannerValidationRejectsBadInput(t)
	now := time.Now().Unix()
	pastID, err := d.CreateCampaignBanner(CampaignBanner{
		Name: "Expired", Enabled: true, StartsAt: now - 7200, EndsAt: now - 3600,
		LinkURL: "https://example.com/old", AltText: "Old",
	})
	mustNoErr(t, "create past banner", err)
	activeID, err := d.CreateCampaignBanner(CampaignBanner{
		Name: "Active", Enabled: true, StartsAt: now - 60, EndsAt: now + 3600,
		Direction: SignatureDirectionExternal, Position: BannerPosTopOfMessage,
		LinkURL: "https://example.com/live", ImageURL: "https://example.com/banner.png", AltText: "Live",
	})
	mustNoErr(t, "create active banner", err)
	futureID, err := d.CreateCampaignBanner(CampaignBanner{
		Name: "Future", Enabled: true, StartsAt: now + 3600, EndsAt: now + 7200,
		HTMLTemplate: "<p>Soon</p>",
	})
	mustNoErr(t, "create future banner", err)
	active, err := d.ListActiveCampaignBanners(now)
	mustNoErr(t, "ListActiveCampaignBanners", err)
	if len(active) != 1 || active[0].ID != activeID || active[0].ID == pastID || active[0].ID == futureID {
		t.Fatalf("active banners = %+v, want only id=%d", active, activeID)
	}
}

func assertBannerValidationRejectsBadInput(t *testing.T) {
	t.Helper()
	bad := []CampaignBanner{
		{Name: "JSLink", LinkURL: "javascript:alert(1)"},
		{Name: "JSImg", ImageURL: "data:image/png;base64,AAA"},
		{Name: "BadWindow", StartsAt: 200, EndsAt: 100, HTMLTemplate: "<p>x</p>"},
		{Name: "BadPos", Position: "middle", HTMLTemplate: "<p>x</p>"},
		{Name: "Empty", ScopeType: RuleScopeGlobal},
	}
	for i := range bad {
		norm := NormalizeCampaignBanner(bad[i])
		if err := ValidateCampaignBanner(norm); err == nil {
			t.Fatalf("case %d expected validation error for %+v", i, norm)
		}
	}
}

func TestUserGroupAddressesAndSenderProfilePhone(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	seedUser(t, d, root, "alice@acme.test", "secret-pw1")
	existed, err := d.SetUserProperties("alice@acme.test", map[uint32]string{
		0x3A18001F: "Engineering",
		0x3A1C001F: "+905551112233",
	})
	mustNoErr(t, "SetUserProperties", err)
	wantEq(t, "SetUserProperties existed", existed, true)
	teamID, err := d.CreateMList("team@acme.test", MListTypeNormal, 0)
	mustNoErr(t, "create static list", err)
	if teamID <= 0 {
		t.Fatalf("teamID = %d", teamID)
	}
	ok, err := d.SetMembers("team@acme.test", []string{"alice@acme.test"})
	mustNoErr(t, "set members", err)
	wantEq(t, "set members existed", ok, true)
	dynID, err := d.CreateDynamicMList("eng-dyn@acme.test", 0, DynamicGroupFilter{
		MatchMode: "all",
		Rules:     []DynamicFilterRule{{Field: "department", Operator: "equals", Value: "Engineering"}},
	})
	mustNoErr(t, "create dynamic list", err)
	if dynID <= 0 {
		t.Fatalf("dynID = %d", dynID)
	}
	groups, err := d.UserGroupAddresses("alice@acme.test")
	mustNoErr(t, "UserGroupAddresses", err)
	if !slices.Contains(groups, "team@acme.test") || !slices.Contains(groups, "eng-dyn@acme.test") {
		t.Fatalf("groups = %v, want team@acme.test and eng-dyn@acme.test", groups)
	}
	prof, err := d.SenderProfile("alice@acme.test")
	mustNoErr(t, "SenderProfile", err)
	wantEq(t, "phone fallback to mobile", prof["phone"], "+905551112233")
}
