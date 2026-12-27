package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSensitivityCLIFlags(t *testing.T) {
	// Source: CLI parity spec for set-sensitivity-settings and create/update-sensitivity-label flags with hostile rejections.
	assertSensitivitySettingFlags(t)
	assertSensitivityLabelFlags(t)
}

func assertSensitivitySettingFlags(t *testing.T) {
	t.Helper()
	cfg := directory.DefaultSensitivityLabelSettings()
	for _, arg := range []string{"--enabled=false", "--require-label=true", "--auto-encrypt-enabled=false", "--default-label-id=" + directory.BuiltinLabelInternalUUID} {
		if err := applySensitivitySettingFlag(arg, &cfg); err != nil {
			t.Fatalf("applySensitivitySettingFlag(%q): %v", arg, err)
		}
	}
	if cfg.Enabled || !cfg.RequireLabel || cfg.AutoEncryptEnabled {
		t.Fatalf("unexpected boolean settings: %+v", cfg)
	}
	if cfg.DefaultLabelID != directory.BuiltinLabelInternalUUID {
		t.Fatalf("unexpected default label id: %q", cfg.DefaultLabelID)
	}
	if err := applySensitivitySettingFlag("--bogus=1", &cfg); err == nil {
		t.Fatal("expected unknown setting flag rejected")
	}
}

func assertSensitivityLabelFlags(t *testing.T) {
	t.Helper()
	var lbl directory.SensitivityLabel
	for _, arg := range []string{"--level=3", "--mapi-sensitivity=3", "--auto-encrypt=required", "--external=block", "--watermark=true", "--watermark-text={email}", "--enabled=false"} {
		if err := applySensitivityLabelFlag(arg, &lbl); err != nil {
			t.Fatalf("applySensitivityLabelFlag(%q): %v", arg, err)
		}
	}
	assertParsedSensitivityLabel(t, lbl)
	if err := applySensitivityLabelFlag("--level=abc", &lbl); err == nil {
		t.Fatal("expected non-integer level rejected")
	}
	if err := applySensitivityLabelFlag("missingequals", &lbl); err == nil {
		t.Fatal("expected malformed flag rejected")
	}
}

func assertParsedSensitivityLabel(t *testing.T, lbl directory.SensitivityLabel) {
	t.Helper()
	if lbl.Level != 3 || lbl.MAPISensitivity != 3 || lbl.AutoEncryptMode != "required" {
		t.Fatalf("unexpected label level/enc flags: %+v", lbl)
	}
	if lbl.ExternalPolicy != "block" || !lbl.WatermarkEnabled || lbl.Enabled {
		t.Fatalf("unexpected label policy flags: %+v", lbl)
	}
}

func TestSensitivityAutoRuleCLIFlags(t *testing.T) {
	// Source: CLI parity spec for create/update-sensitivity-auto-rule flags with hostile rejections.
	var r directory.SensitivityAutoLabelRule
	for _, arg := range []string{
		"--name=IBAN Rule", "--scope-type=global", "--priority=15", "--direction=outbound",
		"--mode=apply", "--label-uuid=" + directory.BuiltinLabelConfidentialUUID,
		"--builtins=iban,credit_card", "--keywords=secret,salary", "--scan-attachments=true",
		"--attachment-extensions=pdf,docx", "--override-manual=false", "--allow-downgrade=false",
	} {
		if err := applyAutoLabelRuleFlag(arg, &r); err != nil {
			t.Fatalf("applyAutoLabelRuleFlag(%q): %v", arg, err)
		}
	}
	if r.Name != "IBAN Rule" || r.Mode != "apply" || r.Priority != 15 || !r.Detectors.ScanAttachments {
		t.Fatalf("unexpected parsed auto rule: %+v", r)
	}
	if err := applyAutoLabelRuleFlag("--bogus=1", &r); err == nil {
		t.Fatal("expected unknown flag rejected")
	}
	if err := applyAutoLabelRuleFlag("--priority=nope", &r); err == nil {
		t.Fatal("expected non-integer priority rejected")
	}
}
