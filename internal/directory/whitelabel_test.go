package directory

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWhiteLabelInheritanceAndAssets(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected test db handle")
	}
	root := t.TempDir()
	orgID, err := d.CreateOrg("AcmeCorp", "Acme Organization")
	mustNoErr(t, "CreateOrg", err)
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "acme-wl.test")
	if homedir == "" || maildir == "" {
		t.Fatal("expected domain paths")
	}
	attached, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	wantEq(t, "domain attached", attached, true)
	_, err = d.CreateDomainAlias("alias-wl.test", domID, true, false, false, false)
	mustNoErr(t, "CreateDomainAlias", err)

	orgBrand := DomainBranding{
		AppName:         "Acme Org Mail",
		PrimaryColor:    "#112233",
		FooterText:      "Org Footer",
		PrivacyURL:      "https://acme-wl.test/privacy",
		TermsURL:        "https://acme-wl.test/terms",
		DarkTextColor:   "#eeeeee",
		BackgroundColor: "#f8fafc",
	}
	ok, err := d.SetOrgBranding(orgID, orgBrand)
	mustNoErr(t, "SetOrgBranding", err)
	wantEq(t, "org updated", ok, true)

	domBrand := DomainBranding{
		AppName:      "Acme Domain Mail",
		AccentColor:  "#2255aa",
		LoginBgColor: "#0f172a",
	}
	mustNoErr(t, "SetDomainBranding", d.SetDomainBranding("acme-wl.test", domBrand))

	safeSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="#112233"/></svg>`)
	orgLogo, err := d.UpsertBrandingAsset(BrandingScopeOrg, orgID, BrandingAssetLogo, safeSVG)
	mustNoErr(t, "UpsertBrandingAsset org logo", err)
	wantEq(t, "svg content type", orgLogo.ContentType, "image/svg+xml")

	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R'}
	domFav, err := d.UpsertBrandingAsset(BrandingScopeDomain, domID, BrandingAssetFavicon, pngBytes)
	mustNoErr(t, "UpsertBrandingAsset domain favicon", err)
	wantEq(t, "png content type", domFav.ContentType, "image/png")

	eff, has, err := d.GetEffectiveDomainBranding("alias-wl.test")
	mustNoErr(t, "GetEffectiveDomainBranding alias", err)
	wantEq(t, "has branding", has, true)
	wantEq(t, "app name overridden by domain", eff.AppName, "Acme Domain Mail")
	wantEq(t, "primary color inherited from org", eff.PrimaryColor, "#112233")
	wantEq(t, "privacy url inherited from org", eff.PrivacyURL, "https://acme-wl.test/privacy")
	wantEq(t, "accent from domain", eff.AccentColor, "#2255aa")
	wantEq(t, "logo inherited from org asset", eff.LogoURL, orgLogo.URL)
	wantEq(t, "favicon from domain asset", eff.FaviconURL, domFav.URL)

	hostileSVG := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if _, aErr := d.UpsertBrandingAsset(BrandingScopeDomain, domID, BrandingAssetLogo, hostileSVG); !errors.Is(aErr, ErrInvalidBrandingAsset) {
		t.Fatalf("hostile svg err = %v, want ErrInvalidBrandingAsset", aErr)
	}
	if _, aErr := d.UpsertBrandingAsset(BrandingScopeDomain, domID, BrandingAssetLogo, []byte("not-an-image")); !errors.Is(aErr, ErrInvalidBrandingAsset) {
		t.Fatalf("bad magic err = %v, want ErrInvalidBrandingAsset", aErr)
	}
	if _, aErr := d.UpsertBrandingAsset(BrandingScopeDomain, domID, BrandingAssetFavicon, bytes.Repeat([]byte{0x01}, MaxFaviconAssetBytes+1)); !errors.Is(aErr, ErrInvalidBrandingAsset) {
		t.Fatalf("oversized favicon err = %v, want ErrInvalidBrandingAsset", aErr)
	}

	orgBrandingAfter, _, err := d.GetOrgBranding(orgID)
	mustNoErr(t, "GetOrgBranding after hostile", err)
	wantEq(t, "org branding untouched", orgBrandingAfter.AppName, "Acme Org Mail")

	deleted, err := d.DeleteBrandingAsset(BrandingScopeDomain, domID, BrandingAssetFavicon)
	mustNoErr(t, "DeleteBrandingAsset", err)
	wantEq(t, "deleted favicon", deleted, true)
}

func TestSystemEmailTemplatesAndQuotaState(t *testing.T) {
	d, db := freshDirectory(t)
	if _, err := db.Exec(`DELETE FROM system_email_settings`); err != nil {
		t.Fatalf("clean system_email_settings: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM system_email_settings`); err != nil {
			t.Logf("cleanup system_email_settings: %v", err)
		}
	})
	root := t.TempDir()
	orgID, err := d.CreateOrg("TplOrg", "")
	mustNoErr(t, "CreateOrg", err)
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "tpl-wl.test")
	if homedir == "" || maildir == "" {
		t.Fatal("expected domain paths")
	}
	_, err = d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	_, err = d.CreateDomainAlias("tpl-alias.test", domID, true, false, false, false)
	mustNoErr(t, "CreateDomainAlias", err)

	_, found, err := d.GetSystemEmailSettings()
	mustNoErr(t, "GetSystemEmailSettings default", err)
	wantEq(t, "default settings row absent", found, false)

	badSettings := DefaultSystemEmailSettings()
	badSettings.QuotaWarnThresholdPct = 10
	if sErr := d.SetSystemEmailSettings(badSettings); sErr == nil {
		t.Fatal("expected threshold 10 to be rejected")
	}

	goodSettings := SystemEmailSettings{
		WelcomeAutoSend:          true,
		QuotaWarnEnabled:         true,
		QuotaWarnThresholdPct:    80,
		QuotaWarnCooldownHours:   12,
		QuotaWarnIntervalMinutes: 30,
	}
	mustNoErr(t, "SetSystemEmailSettings", d.SetSystemEmailSettings(goodSettings))
	gotSettings, found, err := d.GetSystemEmailSettings()
	mustNoErr(t, "GetSystemEmailSettings saved", err)
	wantEq(t, "settings row present", found, true)
	wantEq(t, "welcome auto send", gotSettings.WelcomeAutoSend, true)

	_, err = d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeGlobal, ScopeID: 0, Kind: SystemTemplateWelcome, Enabled: true,
		SubjectTemplate: "Global Welcome", HTMLTemplate: "<p>Global</p>", TextTemplate: "Global",
	})
	mustNoErr(t, "upsert global welcome", err)
	_, err = d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeOrg, ScopeID: orgID, Kind: SystemTemplateWelcome, Enabled: true,
		SubjectTemplate: "Org Welcome", HTMLTemplate: "<p>Org</p>", TextTemplate: "Org",
	})
	mustNoErr(t, "upsert org welcome", err)
	resolved, ok, err := d.ResolveSystemEmailTemplate("tpl-alias.test", SystemTemplateWelcome, "")
	mustNoErr(t, "resolve org via alias", err)
	wantEq(t, "resolved org found", ok, true)
	wantEq(t, "resolved org subject", resolved.SubjectTemplate, "Org Welcome")

	_, err = d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeDomain, ScopeID: domID, Kind: SystemTemplateWelcome, Enabled: true,
		SubjectTemplate: "Domain Welcome", HTMLTemplate: "<p>Domain</p>", TextTemplate: "Domain",
	})
	mustNoErr(t, "upsert domain welcome", err)
	resolved, ok, err = d.ResolveSystemEmailTemplate("tpl-alias.test", SystemTemplateWelcome, "")
	mustNoErr(t, "resolve domain via alias", err)
	wantEq(t, "resolved domain found", ok, true)
	wantEq(t, "resolved domain subject", resolved.SubjectTemplate, "Domain Welcome")

	assertSystemTemplateLangPrecedence(t, d, domID)

	badTpl := SystemEmailTemplate{
		ScopeType: BrandingScopeGlobal, ScopeID: 0, Kind: SystemTemplateOOF, Enabled: true,
		SubjectTemplate: "Bad\r\nHeader", HTMLTemplate: "<p>x</p>",
	}
	if _, tErr := d.UpsertSystemEmailTemplate(badTpl); !errors.Is(tErr, ErrInvalidSystemEmailTemplate) {
		t.Fatalf("CRLF subject err = %v, want ErrInvalidSystemEmailTemplate", tErr)
	}

	now := time.Unix(1750000000, 0)
	mustNoErr(t, "RecordQuotaWarningSent 1", d.RecordQuotaWarningSent("alice@tpl-wl.test", 900, 1000, 90, now))
	mustNoErr(t, "RecordQuotaWarningSent 2", d.RecordQuotaWarningSent("alice@tpl-wl.test", 950, 1000, 95, now.Add(time.Hour)))
	qs, ok, err := d.GetQuotaWarningState("alice@tpl-wl.test")
	mustNoErr(t, "GetQuotaWarningState", err)
	wantEq(t, "quota state found", ok, true)
	wantEq(t, "warn count incremented", qs.WarnCount, 2)
	wantEq(t, "last percent", qs.LastPercent, 95)

	mustNoErr(t, "ClearQuotaWarningState", d.ClearQuotaWarningState("alice@tpl-wl.test"))
	_, ok, err = d.GetQuotaWarningState("alice@tpl-wl.test")
	mustNoErr(t, "GetQuotaWarningState after clear", err)
	wantEq(t, "quota state cleared", ok, false)

	// Verify org and domain purge cascade remove assets and templates.
	mustNoErr(t, "seed quota state for purge", d.RecordQuotaWarningSent("purge@tpl-wl.test", 900, 1000, 90, now))
	mustCreateUser(t, d, root, "purge@tpl-wl.test", "StrongPass123!")
	_, err = d.UpsertBrandingAsset(BrandingScopeDomain, domID, BrandingAssetLogo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
	mustNoErr(t, "seed domain asset", err)
	_, err = d.UpsertBrandingAsset(BrandingScopeOrg, orgID, BrandingAssetLogo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`))
	mustNoErr(t, "seed org asset", err)

	purged, err := d.PurgeDomain(domID, false)
	mustNoErr(t, "PurgeDomain", err)
	wantEq(t, "domain purged", purged, true)
	var cnt int
	mustNoErr(t, "count domain assets", db.QueryRow(`SELECT COUNT(*) FROM branding_assets WHERE scope_type='domain' AND scope_id=?`, domID).Scan(&cnt))
	wantEq(t, "domain assets purged", cnt, 0)
	mustNoErr(t, "count quota state", db.QueryRow(`SELECT COUNT(*) FROM quota_warning_state WHERE user_email='purge@tpl-wl.test'`).Scan(&cnt))
	wantEq(t, "quota warning state purged", cnt, 0)

	deletedOrg, err := d.DeleteOrg(orgID)
	mustNoErr(t, "DeleteOrg", err)
	wantEq(t, "org deleted", deletedOrg, true)
	mustNoErr(t, "count org assets", db.QueryRow(`SELECT COUNT(*) FROM branding_assets WHERE scope_type='org' AND scope_id=?`, orgID).Scan(&cnt))
	wantEq(t, "org assets purged", cnt, 0)
	mustNoErr(t, "count org templates", db.QueryRow(`SELECT COUNT(*) FROM system_email_templates WHERE scope_type='org' AND scope_id=?`, orgID).Scan(&cnt))
	wantEq(t, "org templates purged", cnt, 0)
	if !strings.Contains(resolved.SubjectTemplate, "Domain") {
		t.Fatal("unexpected resolved subject")
	}
}

func assertSystemTemplateLangPrecedence(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	if _, err := d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeDomain, ScopeID: domID, Kind: SystemTemplateWelcome, Lang: "tr", Enabled: true,
		SubjectTemplate: "Domain Hoş Geldiniz", HTMLTemplate: "<p>TR</p>", TextTemplate: "TR",
	}); err != nil {
		t.Fatalf("upsert domain TR welcome: %v", err)
	}
	if _, err := d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeDomain, ScopeID: domID, Kind: SystemTemplateWelcome, Lang: "en", Enabled: true,
		SubjectTemplate: "Domain EN Welcome", HTMLTemplate: "<p>EN</p>", TextTemplate: "EN",
	}); err != nil {
		t.Fatalf("upsert domain EN welcome: %v", err)
	}
	if _, err := d.UpsertSystemEmailTemplate(SystemEmailTemplate{
		ScopeType: BrandingScopeDomain, ScopeID: domID, Kind: SystemTemplateWelcome, Lang: "de", Enabled: true,
		SubjectTemplate: "Bad Lang", HTMLTemplate: "<p>DE</p>", TextTemplate: "DE",
	}); !errors.Is(err, ErrInvalidSystemEmailTemplate) {
		t.Fatalf("invalid lang err = %v, want ErrInvalidSystemEmailTemplate", err)
	}
	resTR, ok, err := d.ResolveSystemEmailTemplate("tpl-alias.test", SystemTemplateWelcome, "tr")
	mustNoErr(t, "resolve TR", err)
	wantEq(t, "TR found", ok, true)
	wantEq(t, "TR subject", resTR.SubjectTemplate, "Domain Hoş Geldiniz")
	resEN, ok, err := d.ResolveSystemEmailTemplate("tpl-alias.test", SystemTemplateWelcome, "en")
	mustNoErr(t, "resolve EN", err)
	wantEq(t, "EN found", ok, true)
	wantEq(t, "EN subject", resEN.SubjectTemplate, "Domain EN Welcome")
	deleted, err := d.DeleteSystemEmailTemplate(BrandingScopeDomain, domID, SystemTemplateWelcome, "tr")
	mustNoErr(t, "delete TR", err)
	wantEq(t, "TR deleted", deleted, true)
	resFallback, ok, err := d.ResolveSystemEmailTemplate("tpl-alias.test", SystemTemplateWelcome, "tr")
	mustNoErr(t, "resolve TR fallback", err)
	wantEq(t, "TR fallback found", ok, true)
	wantEq(t, "TR fell back to domain default", resFallback.SubjectTemplate, "Domain Welcome")
	enRows, err := d.ListSystemEmailTemplates(BrandingScopeDomain, domID, SystemTemplateWelcome, "en")
	mustNoErr(t, "list EN", err)
	wantEq(t, "EN row preserved", len(enRows), 1)
}
