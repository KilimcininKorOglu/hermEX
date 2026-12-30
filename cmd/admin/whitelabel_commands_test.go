package main

import (
	"testing"

	"hermex/internal/directory"
)

func assertSystemEmailFlagParsing(t *testing.T) {
	t.Helper()
	set := directory.DefaultSystemEmailSettings()
	if err := applySystemEmailSettingsFlags([]string{"--threshold=10"}, &set); err == nil {
		t.Fatal("expected invalid threshold=10 to fail")
	}
	if err := applySystemEmailSettingsFlags([]string{"--welcome-auto=true", "--threshold=90"}, &set); err != nil {
		t.Fatalf("unexpected valid flag error: %v", err)
	}
	if !set.WelcomeAutoSend || set.QuotaWarnThresholdPct != 90 {
		t.Fatalf("unexpected parsed settings: %+v", set)
	}
}

func assertBrandingFlagParsing(t *testing.T) {
	t.Helper()
	var b directory.DomainBranding
	args := []string{
		"--accent=#123456",
		"--privacy=https://example.com/privacy",
		"--legal=Acme Corp",
		"--radius=lg",
		"--font=inter",
		"--login-layout=centered",
		"--logo-align=center",
		"--logo-size=lg",
		"--sidebar-logo-mode=logo-only",
	}
	if err := parseBrandingOptions(args, &b); err != nil {
		t.Fatalf("parseBrandingOptions: %v", err)
	}
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"AccentColor", b.AccentColor, "#123456"},
		{"PrivacyURL", b.PrivacyURL, "https://example.com/privacy"},
		{"LegalNotice", b.LegalNotice, "Acme Corp"},
		{"BorderRadius", b.BorderRadius, "lg"},
		{"FontFamily", b.FontFamily, "inter"},
		{"LoginLayout", b.LoginLayout, "centered"},
		{"LogoAlign", b.LogoAlign, "center"},
		{"LogoSize", b.LogoSize, "lg"},
		{"SidebarLogoMode", b.SidebarLogoMode, "logo-only"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Fatalf("%s = %q, want %q (%+v)", c.name, c.got, c.want, b)
		}
	}
}

func assertCLIFlagParsing(t *testing.T) {
	t.Helper()
	assertSystemEmailFlagParsing(t)
	assertBrandingFlagParsing(t)
	assertTemplateLangFlagParsing(t)
}

func assertTemplateLangFlagParsing(t *testing.T) {
	t.Helper()
	var lang, subject, htmlBody, textBody string
	enabled := true
	if err := parseTemplateContentFlags([]string{"--lang=tr", "--subject=Merhaba"}, &lang, &enabled, &subject, &htmlBody, &textBody); err != nil {
		t.Fatalf("parseTemplateContentFlags(tr): %v", err)
	}
	if lang != "tr" || subject != "Merhaba" {
		t.Fatalf("unexpected template flags: lang=%q subject=%q", lang, subject)
	}
	if err := parseTemplateContentFlags([]string{"--lang=de"}, &lang, &enabled, &subject, &htmlBody, &textBody); err == nil {
		t.Fatal("expected unsupported --lang=de to fail")
	}
	if _, err := parseOptionalLangArg([]string{"--lang=fr"}); err == nil {
		t.Fatal("expected unsupported optional --lang=fr to fail")
	}
}

func TestWhiteLabelCLICommandsAndValidation(t *testing.T) {
	names := make(map[string]bool)
	for i := range commands {
		names[commands[i].name] = true
	}
	want := []string{
		"set-org-branding",
		"branding-theme",
		"set-branding-draft",
		"publish-branding",
		"discard-branding-draft",
		"rollback-branding",
		"upload-branding-asset",
		"delete-branding-asset",
		"show-system-email-settings",
		"set-system-email-settings",
		"list-system-email-templates",
		"show-system-email-template",
		"set-system-email-template",
		"delete-system-email-template",
		"preview-system-email-template",
	}
	for i := range want {
		if !names[want[i]] {
			t.Errorf("missing CLI subcommand %q", want[i])
		}
	}
	assertCLIFlagParsing(t)
}
