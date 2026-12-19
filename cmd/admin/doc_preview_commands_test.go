package main

import (
	"encoding/json"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestDocumentPreviewSettingsCLIFlags(t *testing.T) {
	cur := directory.DefaultDocumentPreviewSettings()
	got, err := applyDocPreviewFlags([]string{
		"--enabled=on",
		"--allow-pdf=on",
		"--allow-office=on",
		"--allow-eml=on",
		"--allow-calendar-contact=on",
		"--allow-code=off",
		"--allow-images=on",
		"--max-bytes=12582912",
		"--max-code-lines=4000",
		"--onlyoffice-enabled=on",
		"--onlyoffice-url=https://docs.example.test",
		"--onlyoffice-public-base-url=https://mail.example.test",
		"--onlyoffice-allow-internal=off",
		"--onlyoffice-jwt-secret=cli-secret-val",
	}, cur)
	if err != nil {
		t.Fatalf("applyDocPreviewFlags: %v", err)
	}
	assertDocPreviewCLIFlags(t, got)
	assertDocPreviewCLIErrors(t, cur)
}

func assertDocPreviewCLIFlags(t *testing.T, got directory.DocumentPreviewSettings) {
	t.Helper()
	if got.AllowCode || got.MaxFileBytes != 12582912 || got.MaxCodeLines != 4000 {
		t.Fatalf("unexpected parsed scalar flags: %+v", got)
	}
	if !got.OnlyOfficeEnabled || got.OnlyOfficeURL != "https://docs.example.test" || got.OnlyOfficePublicBaseURL != "https://mail.example.test" {
		t.Fatalf("unexpected ONLYOFFICE flags: %+v", got)
	}
	raw, err := json.Marshal(got.Redacted())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "cli-secret-val") {
		t.Fatalf("redacted output leaked secret: %s", raw)
	}
}

func assertDocPreviewCLIErrors(t *testing.T, cur directory.DocumentPreviewSettings) {
	t.Helper()
	if _, err := applyDocPreviewFlags([]string{"--max-code-lines=10"}, cur); err == nil {
		t.Fatal("expected out-of-range max-code-lines rejection")
	}
	if _, err := applyDocPreviewFlags([]string{"--onlyoffice-enabled=on"}, cur); err == nil {
		t.Fatal("expected missing onlyoffice_url rejection")
	}
	if _, err := applyDocPreviewFlags([]string{"--bogus=on"}, cur); err == nil {
		t.Fatal("expected unknown flag rejection")
	}
}
