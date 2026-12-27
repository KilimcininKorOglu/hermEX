package directory

import (
	"strings"
	"testing"
)

func TestSensitivityAutoLabelRuleCRUDAndValidation(t *testing.T) {
	// Source: Auto-labeling directory contract requiring valid CRUD, non-null empty list,
	// scope/label existence validation, and rejection of hostile regex/direction/mode inputs.
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	t.Cleanup(func() {
		if _, cErr := db.Exec("DELETE FROM sensitivity_auto_label_rules"); cErr != nil {
			t.Errorf("cleanup auto label rules: %v", cErr)
		}
	})
	assertAutoLabelEmptyAndBadCases(t, d)
	assertAutoLabelLifecycle(t, d)
}

func assertAutoLabelEmptyAndBadCases(t *testing.T, d *SQLDirectory) {
	t.Helper()
	empty, err := d.ListSensitivityAutoLabelRules()
	if err != nil {
		t.Fatalf("list empty: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected non-nil empty slice, got %#v", empty)
	}
	badCases := []SensitivityAutoLabelRule{
		{Name: "NoDet", Direction: RuleDirAny, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelConfidentialUUID},
		{Name: "BadMode", Direction: RuleDirOutbound, Mode: "force", LabelUUID: BuiltinLabelConfidentialUUID, Detectors: AutoLabelDetectors{Keywords: []string{"secret"}}},
		{Name: "BadDir", Direction: "sideways", Mode: AutoLabelModeRecommend, LabelUUID: BuiltinLabelConfidentialUUID, Detectors: AutoLabelDetectors{Keywords: []string{"secret"}}},
		{Name: "BadLabel", Direction: RuleDirInbound, Mode: AutoLabelModeApply, LabelUUID: "00000000-0000-4000-8000-000000000099", Detectors: AutoLabelDetectors{Keywords: []string{"secret"}}},
		{Name: "BadRegex", Direction: RuleDirAny, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelConfidentialUUID, Detectors: AutoLabelDetectors{Regexes: []string{"[unclosed"}}},
		{Name: "BadExt", Direction: RuleDirAny, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelConfidentialUUID, Detectors: AutoLabelDetectors{AttachmentExtensions: []string{"../pdf"}}},
		{Name: "Bad\nName", Direction: RuleDirAny, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelConfidentialUUID, Detectors: AutoLabelDetectors{Keywords: []string{"x"}}},
	}
	for i := range badCases {
		if _, cErr := d.CreateSensitivityAutoLabelRule(badCases[i]); cErr == nil {
			t.Fatalf("case %d (%s) expected error, got nil", i, badCases[i].Name)
		}
	}
}

func assertAutoLabelLifecycle(t *testing.T, d *SQLDirectory) {
	t.Helper()
	id, err := d.CreateSensitivityAutoLabelRule(SensitivityAutoLabelRule{
		Name: "IBAN Rule", ScopeType: RuleScopeGlobal, Priority: 20, Enabled: true,
		Direction: RuleDirOutbound, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelConfidentialUUID,
		Detectors: AutoLabelDetectors{Builtin: []string{"iban"}, ScanAttachments: true, AttachmentExtensions: []string{".PDF"}},
		PolicyTip: "IBAN detected",
	})
	if err != nil || id <= 0 {
		t.Fatalf("create valid rule: id=%d err=%v", id, err)
	}
	got, found, err := d.GetSensitivityAutoLabelRule(id)
	if err != nil || !found {
		t.Fatalf("get rule: found=%v err=%v", found, err)
	}
	if len(got.Detectors.AttachmentExtensions) != 1 || got.Detectors.AttachmentExtensions[0] != "pdf" {
		t.Fatalf("expected normalized extension pdf, got %#v", got.Detectors.AttachmentExtensions)
	}
	got.Mode = AutoLabelModeRecommend
	got.Enabled = false
	if ok, uErr := d.UpdateSensitivityAutoLabelRule(got); uErr != nil || !ok {
		t.Fatalf("update rule: ok=%v err=%v", ok, uErr)
	}
	assertAutoLabelCleanupAndMissingScope(t, d, id)
}

func assertAutoLabelCleanupAndMissingScope(t *testing.T, d *SQLDirectory, id int64) {
	t.Helper()
	active, err := d.ListActiveSensitivityAutoLabelRules()
	if err != nil || len(active) != 0 {
		t.Fatalf("expected 0 active rules, got %d err=%v", len(active), err)
	}
	if ok, dErr := d.DeleteSensitivityAutoLabelRule(id); dErr != nil || !ok {
		t.Fatalf("delete rule: ok=%v err=%v", ok, dErr)
	}
	if _, err := d.CreateSensitivityAutoLabelRule(SensitivityAutoLabelRule{
		Name: "MissingScope", ScopeType: RuleScopeDomain, ScopeID: 999999,
		Direction: RuleDirAny, Mode: AutoLabelModeApply, LabelUUID: BuiltinLabelPublicUUID,
		Detectors: AutoLabelDetectors{Keywords: []string{"pub"}},
	}); err == nil || !strings.Contains(err.Error(), "domain") {
		t.Fatalf("expected missing domain scope error, got %v", err)
	}
}
