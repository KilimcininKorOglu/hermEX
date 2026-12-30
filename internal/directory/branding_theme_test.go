package directory

import (
	"errors"
	"testing"
)

func TestBrandingThemeValidationRejectsUnsafeTokensAndLayouts(t *testing.T) {
	// Source: structured CSS token allowlist requirement (no arbitrary CSS, url(), or unknown values).
	valid := DomainBranding{
		AppName:              "Acme Mail",
		PrimaryColor:         "#0f766e",
		BorderColor:          "#cbd5e1",
		MutedColor:           "#f1f5f9",
		SidebarTextColor:     "#0f172a",
		InputColor:           "#ffffff",
		ButtonTextColor:      "#ffffff",
		RingColor:            "#0f766e",
		LoginCardColor:       "#ffffff",
		DarkBorderColor:      "#334155",
		DarkMutedColor:       "#1e293b",
		DarkSidebarColor:     "#0f172a",
		DarkSidebarTextColor: "#f8fafc",
		DarkInputColor:       "#1e293b",
		DarkButtonTextColor:  "#020617",
		DarkRingColor:        "#14b8a6",
		DarkLoginCardColor:   "#111827",
		BorderRadius:         "md",
		FontFamily:           "inter",
		LoginCardRadius:      "lg",
		LoginCardShadow:      "soft",
		ButtonStyle:          "solid",
		LogoAlign:            "center",
		LoginLayout:          "split",
		LogoSize:             "lg",
		SidebarLogoMode:      "logo-only",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid theme rejected: %v", err)
	}

	cases := []struct {
		name string
		edit func(*DomainBranding)
	}{
		{"bad-border-color", func(b *DomainBranding) { b.BorderColor = "url(https://evil.test)" }},
		{"bad-dark-sidebar", func(b *DomainBranding) { b.DarkSidebarColor = "expression(alert(1))" }},
		{"bad-radius", func(b *DomainBranding) { b.BorderRadius = "999px; background:red" }},
		{"bad-font", func(b *DomainBranding) { b.FontFamily = "Comic Sans MS" }},
		{"bad-card-radius", func(b *DomainBranding) { b.LoginCardRadius = "huge" }},
		{"bad-card-shadow", func(b *DomainBranding) { b.LoginCardShadow = "neon" }},
		{"bad-button-style", func(b *DomainBranding) { b.ButtonStyle = "glass" }},
		{"bad-logo-align", func(b *DomainBranding) { b.LogoAlign = "justify" }},
		{"bad-login-layout", func(b *DomainBranding) { b.LoginLayout = "mosaic" }},
		{"bad-logo-size", func(b *DomainBranding) { b.LogoSize = "xxl" }},
		{"bad-sidebar-mode", func(b *DomainBranding) { b.SidebarLogoMode = "hidden" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := valid
			tc.edit(&b)
			if err := b.Validate(); !errors.Is(err, ErrInvalidBranding) {
				t.Fatalf("%s: err = %v, want ErrInvalidBranding", tc.name, err)
			}
		})
	}
}

func TestComputeBrandingContrastWCAG(t *testing.T) {
	// Source: WCAG 2.1 AA contrast ratio requirement (4.5:1 normal text, 21:1 black on white).
	ratio, ok := ContrastRatio("#000000", "#ffffff")
	if !ok || ratio != 21 {
		t.Fatalf("ContrastRatio(#000000,#ffffff) = (%v,%v), want (21,true)", ratio, ok)
	}
	low := ComputeBrandingContrast(DomainBranding{
		PrimaryColor:    "#cbd5e1",
		ButtonTextColor: "#e2e8f0",
	})
	if low.Warnings == 0 {
		t.Fatalf("expected low-contrast warning for #e2e8f0 on #cbd5e1, got %+v", low)
	}
	var found bool
	for _, chk := range low.Checks {
		if chk.Pair == "light.button" {
			found = true
			if chk.PassAA {
				t.Fatalf("light.button should fail WCAG AA: %+v", chk)
			}
		}
	}
	if !found {
		t.Fatalf("missing light.button check: %+v", low.Checks)
	}
}

func seedThemeTestOrgDomain(t *testing.T, d *SQLDirectory) (int64, string) {
	t.Helper()
	root := t.TempDir()
	orgID, err := d.CreateOrg("ThemeOrg", "Theme Organization")
	mustNoErr(t, "CreateOrg", err)
	domID, homedir, maildir := seedDomainOnDisk(t, d, root, "theme.test")
	if homedir == "" || maildir == "" {
		t.Fatal("expected domain paths")
	}
	attached, err := d.AssignDomainToOrg(domID, orgID)
	mustNoErr(t, "AssignDomainToOrg", err)
	if !attached {
		t.Fatal("expected domain attached to org")
	}
	return orgID, "theme.test"
}

func assertDomainBrandingDraftFlow(t *testing.T, d *SQLDirectory, domain string) {
	t.Helper()
	initial := DomainBranding{AppName: "LiveV1", PrimaryColor: "#111111", LogoAlign: "left", LoginLayout: "centered"}
	mustNoErr(t, "SetDomainBranding", d.SetDomainBranding(domain, initial))
	if err := d.PublishDomainBranding(domain); !errors.Is(err, ErrNoBrandingDraft) {
		t.Fatalf("publish without draft err = %v, want ErrNoBrandingDraft", err)
	}
	draft := DomainBranding{AppName: "DraftV2", PrimaryColor: "#0f766e", LogoAlign: "center", LoginLayout: "split", BorderRadius: "lg"}
	mustNoErr(t, "SetDomainBrandingDraft", d.SetDomainBrandingDraft(domain, draft))
	eff, ok, err := d.GetEffectiveDomainBranding(domain)
	mustNoErr(t, "GetEffectiveDomainBranding", err)
	if !ok || eff.AppName != "LiveV1" {
		t.Fatalf("draft leaked into effective branding: %+v (ok=%v)", eff, ok)
	}
}

func assertDomainBrandingPublishRollback(t *testing.T, d *SQLDirectory, domain string) {
	t.Helper()
	mustNoErr(t, "PublishDomainBranding", d.PublishDomainBranding(domain))
	effAfter, _, err := d.GetEffectiveDomainBranding(domain)
	mustNoErr(t, "GetEffectiveDomainBranding after publish", err)
	if effAfter.AppName != "DraftV2" || effAfter.LoginLayout != "split" || effAfter.BorderRadius != "lg" {
		t.Fatalf("published branding mismatch: %+v", effAfter)
	}
	state, err := d.GetDomainBrandingState(domain)
	mustNoErr(t, "GetDomainBrandingState", err)
	if state.HasDraft || !state.HasPrevious || state.Previous.AppName != "LiveV1" || state.PublishedAt == 0 {
		t.Fatalf("unexpected state after publish: %+v", state)
	}
	assertDomainBrandingRollback(t, d, domain)
}

func assertOrgBrandingDraftDiscard(t *testing.T, d *SQLDirectory, orgID int64) {
	t.Helper()
	draft := DomainBranding{AppName: "OrgDraft", PrimaryColor: "#0f766e"}
	found, err := d.SetOrgBrandingDraft(orgID, draft)
	if err != nil || !found {
		t.Fatalf("SetOrgBrandingDraft: found=%v err=%v", found, err)
	}
	found, err = d.DiscardOrgBrandingDraft(orgID)
	if err != nil || !found {
		t.Fatalf("DiscardOrgBrandingDraft: found=%v err=%v", found, err)
	}
	orgState, err := d.GetOrgBrandingState(orgID)
	mustNoErr(t, "GetOrgBrandingState", err)
	if orgState.HasDraft {
		t.Fatalf("expected org draft discarded: %+v", orgState)
	}
}

func TestBrandingDraftPublishRollbackLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected test db handle")
	}
	orgID, domain := seedThemeTestOrgDomain(t, d)
	assertDomainBrandingDraftFlow(t, d, domain)
	assertDomainBrandingPublishRollback(t, d, domain)
	assertOrgBrandingDraftDiscard(t, d, orgID)
}

func assertDomainBrandingRollback(t *testing.T, d *SQLDirectory, domain string) {
	t.Helper()
	rolled, err := d.RollbackDomainBranding(domain)
	mustNoErr(t, "RollbackDomainBranding", err)
	if !rolled {
		t.Fatal("expected rollback=true")
	}
	effBack, _, err := d.GetEffectiveDomainBranding(domain)
	mustNoErr(t, "GetEffectiveDomainBranding after rollback", err)
	if effBack.AppName != "LiveV1" {
		t.Fatalf("rollback branding = %+v, want LiveV1", effBack)
	}
	afterRB, err := d.GetDomainBrandingState(domain)
	mustNoErr(t, "GetDomainBrandingState after rollback", err)
	if !afterRB.HasPrevious || afterRB.Previous.AppName != "DraftV2" {
		t.Fatalf("rollback did not preserve previous snapshot: %+v", afterRB)
	}
}
