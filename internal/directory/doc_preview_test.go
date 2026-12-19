package directory

import (
	"strings"
	"testing"
)

func TestDocumentPreviewSettingsRoundTripAndSecretWrap(t *testing.T) {
	d, db := freshDirectory(t)
	d.SetKeySecret([]byte("doc-preview-test-master-secret-32"))

	def, found, err := d.GetDocumentPreviewSettings()
	mustNoErr(t, "default GetDocumentPreviewSettings", err)
	wantEq(t, "default found", found, false)
	wantEq(t, "default enabled", def.Enabled, true)
	wantEq(t, "default max bytes", def.MaxFileBytes, DefaultDocPreviewMaxBytes)

	assertDocPreviewValidationRejectsBad(t, def)

	save := def
	save.MaxFileBytes = 8 << 20
	save.MaxCodeLines = 1500
	save.AllowCode = false
	save.OnlyOfficeEnabled = true
	save.OnlyOfficeURL = "https://docs.acme.test/"
	save.OnlyOfficePublicBaseURL = "https://mail.acme.test/"
	save.OnlyOfficeJWTSecretInput = "super-jwt-secret-value"
	mustNoErr(t, "SetDocumentPreviewSettings", d.SetDocumentPreviewSettings(save))

	var rawCol string
	mustNoErr(t, "read raw wrapped column", db.QueryRow(`SELECT onlyoffice_jwt_secret FROM document_preview_settings WHERE id = 1`).Scan(&rawCol))
	if !strings.HasPrefix(rawCol, wrapPrefix) || strings.Contains(rawCol, "super-jwt-secret-value") {
		t.Fatalf("expected encrypted secret column, got %q", rawCol)
	}

	got, found, err := d.GetDocumentPreviewSettings()
	mustNoErr(t, "saved GetDocumentPreviewSettings", err)
	wantEq(t, "saved found", found, true)
	wantEq(t, "saved max bytes", got.MaxFileBytes, 8<<20)
	wantEq(t, "saved url trimmed", got.OnlyOfficeURL, "https://docs.acme.test")
	wantEq(t, "saved secret unwrapped", got.OnlyOfficeJWTSecret, "super-jwt-secret-value")
	wantEq(t, "saved secret set flag", got.OnlyOfficeJWTSecretSet, true)
	red := got.Redacted()
	wantEq(t, "redacted clears secret", red.OnlyOfficeJWTSecret, "")
	wantEq(t, "redacted keeps set flag", red.OnlyOfficeJWTSecretSet, true)

	// Updating metadata with empty secret keeps the existing wrapped secret.
	preserve := got
	preserve.OnlyOfficeJWTSecret = ""
	preserve.OnlyOfficeJWTSecretInput = ""
	preserve.MaxCodeLines = 900
	mustNoErr(t, "preserve secret update", d.SetDocumentPreviewSettings(preserve))
	after, foundAfter, err := d.GetDocumentPreviewSettings()
	mustNoErr(t, "after preserve read", err)
	wantEq(t, "after preserve found", foundAfter, true)
	wantEq(t, "secret preserved", after.OnlyOfficeJWTSecret, "super-jwt-secret-value")
	wantEq(t, "max code lines updated", after.MaxCodeLines, 900)

	// Clearing explicitly removes the stored secret.
	clearReq := after
	clearReq.ClearOnlyOfficeJWTSecret = true
	mustNoErr(t, "clear secret", d.SetDocumentPreviewSettings(clearReq))
	cleared, foundCleared, err := d.GetDocumentPreviewSettings()
	mustNoErr(t, "after clear read", err)
	wantEq(t, "after clear found", foundCleared, true)
	wantEq(t, "secret cleared", cleared.OnlyOfficeJWTSecretSet, false)
}

func assertDocPreviewValidationRejectsBad(t *testing.T, base DocumentPreviewSettings) {
	t.Helper()
	cases := []struct {
		name string
		mod  func(*DocumentPreviewSettings)
	}{
		{"small max_file_bytes", func(s *DocumentPreviewSettings) { s.MaxFileBytes = 1024 }},
		{"huge max_file_bytes", func(s *DocumentPreviewSettings) { s.MaxFileBytes = MaxDocPreviewMaxBytes + 1 }},
		{"small max_code_lines", func(s *DocumentPreviewSettings) { s.MaxCodeLines = 10 }},
		{"onlyoffice enabled without url", func(s *DocumentPreviewSettings) { s.OnlyOfficeEnabled = true; s.OnlyOfficeURL = "" }},
		{"bad url scheme", func(s *DocumentPreviewSettings) { s.OnlyOfficeURL = "javascript:alert(1)" }},
		{"bad public base url", func(s *DocumentPreviewSettings) { s.OnlyOfficePublicBaseURL = "ftp://mail.acme.test" }},
	}
	for _, tc := range cases {
		cand := base
		tc.mod(&cand)
		if err := ValidateDocumentPreviewSettings(cand); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}
}
