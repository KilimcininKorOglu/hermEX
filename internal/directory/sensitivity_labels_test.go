package directory

import (
	"errors"
	"strings"
	"testing"
)

func TestSensitivityLabelsCRUDAndValidation(t *testing.T) {
	// Source: enterprise sensitivity labels spec requiring 4 built-in labels (undeletable), settings defaults (require_label=false), custom label CRUD, and hostile input rejection.
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	t.Cleanup(func() {
		if _, err := db.Exec("DELETE FROM sensitivity_labels WHERE is_builtin = 0"); err != nil {
			t.Errorf("cleanup custom labels: %v", err)
		}
		if err := d.SetSensitivityLabelSettings(DefaultSensitivityLabelSettings()); err != nil {
			t.Errorf("reset settings: %v", err)
		}
	})

	assertBuiltinSensitivityLabels(t, d)
	assertSensitivityValidation(t, d)
	assertSensitivityCustomLifecycle(t, d)
}

func assertBuiltinSensitivityLabels(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cfg, _, err := d.GetSensitivityLabelSettings()
	mustNoErr(t, "get settings", err)
	if !cfg.Enabled || cfg.RequireLabel || !cfg.AutoEncryptEnabled {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	items, err := d.ListSensitivityLabels()
	mustNoErr(t, "list labels", err)
	if len(items) < 4 {
		t.Fatalf("expected at least 4 built-in labels, got %d", len(items))
	}
	pub, ok, err := d.GetSensitivityLabelByUUID(BuiltinLabelPublicUUID)
	mustNoErr(t, "get public", err)
	if !ok || !pub.IsBuiltin || pub.Level != 0 {
		t.Fatalf("unexpected Public label: ok=%v lbl=%+v", ok, pub)
	}
	if _, err := d.DeleteSensitivityLabel(pub.ID); !errors.Is(err, ErrBuiltinSensitivityLabel) {
		t.Fatalf("delete builtin err = %v, want ErrBuiltinSensitivityLabel", err)
	}
}

func assertSensitivityValidation(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []SensitivityLabel{
		{Name: ""},
		{Name: "BadCtl\nLine", Level: 1},
		{Name: "BadLvl", Level: 99},
		{Name: "BadMAPI", MAPISensitivity: 4},
		{Name: "BadEnc", AutoEncryptMode: "forced"},
		{Name: "BadExt", ExternalPolicy: "quarantine"},
		{Name: "BadColor", Color: "red"},
	}
	for i := range bad {
		if err := ValidateSensitivityLabel(bad[i]); err == nil {
			t.Fatalf("expected validation error for case %d: %+v", i, bad[i])
		}
	}
	if err := d.SetSensitivityLabelSettings(SensitivityLabelSettings{Enabled: true, DefaultLabelID: "00000000-0000-4000-8000-999999999999"}); err == nil {
		t.Fatal("expected unknown default_label_id rejected")
	}
}

func assertSensitivityCustomLifecycle(t *testing.T, d *SQLDirectory) {
	t.Helper()
	created, err := d.CreateSensitivityLabel(SensitivityLabel{
		Name:             "Board Only",
		Description:      "Board packets",
		Level:            4,
		Color:            "#7c3aed",
		MAPISensitivity:  3,
		AutoEncryptMode:  SensitivityEncryptRequired,
		ExternalPolicy:   SensitivityExternalBlock,
		WatermarkEnabled: true,
		WatermarkText:    "{email} {label}",
		Enabled:          true,
		SortOrder:        60,
	})
	mustNoErr(t, "create custom", err)
	if created.ID <= 0 || created.IsBuiltin || created.LabelUUID == "" {
		t.Fatalf("unexpected created label: %+v", created)
	}
	created.Name = "Board Restricted"
	created.Level = 5
	updated, ok, err := d.UpdateSensitivityLabel(created)
	mustNoErr(t, "update custom", err)
	if !ok || updated.Name != "Board Restricted" || updated.Level != 5 {
		t.Fatalf("unexpected updated label: ok=%v lbl=%+v", ok, updated)
	}
	lbl, ok, err := d.GetSensitivityLabelByUUID(strings.ToUpper(created.LabelUUID))
	mustNoErr(t, "lookup uppercase uuid", err)
	if !ok || lbl.ID != created.ID {
		t.Fatalf("case-insensitive UUID lookup failed: ok=%v", ok)
	}
	deleted, err := d.DeleteSensitivityLabel(created.ID)
	mustNoErr(t, "delete custom", err)
	if !deleted {
		t.Fatal("expected custom label deleted")
	}
}
