package directory

import (
	"fmt"
	"testing"
)

func TestIRMSettingsAndTemplateLifecycle(t *testing.T) {
	d := freshSQL(t)

	cfg, found, err := d.GetIRMSettings()
	mustNoErr(t, "initial GetIRMSettings", err)
	wantEq(t, "initial irm found", found, false)
	wantEq(t, "initial irm enabled", cfg.Enabled, false)

	mustNoErr(t, "SetIRMSettings enabled", d.SetIRMSettings(IRMSettings{Enabled: true}))
	cfg, found, err = d.GetIRMSettings()
	mustNoErr(t, "GetIRMSettings after save", err)
	wantEq(t, "saved irm found", found, true)
	wantEq(t, "saved irm enabled", cfg.Enabled, true)

	assertInvalidIRMTemplateCreate(t, d)

	id, err := d.CreateIRMTemplate(IRMTemplate{
		Name:              "Confidential",
		Description:       "Do not forward or print",
		ReplyAllowed:      true,
		ReplyAllAllowed:   true,
		ContentExpiryDays: 30,
		Enabled:           true,
	})
	mustNoErr(t, "CreateIRMTemplate", err)
	if id <= 0 {
		t.Fatalf("CreateIRMTemplate returned id=%d", id)
	}

	got, ok, err := d.GetIRMTemplate(id)
	mustNoErr(t, "GetIRMTemplate", err)
	wantEq(t, "GetIRMTemplate found", ok, true)
	wantEq(t, "template name", got.Name, "Confidential")
	wantEq(t, "template expiry", got.ContentExpiryDays, 30)
	if !validIRMUUID(got.TemplateUUID) {
		t.Fatalf("generated UUID invalid: %q", got.TemplateUUID)
	}

	byUUID, ok, err := d.GetIRMTemplateByUUID(got.TemplateUUID)
	mustNoErr(t, "GetIRMTemplateByUUID", err)
	wantEq(t, "GetIRMTemplateByUUID found", ok, true)
	wantEq(t, "GetIRMTemplateByUUID id", byUUID.ID, id)

	got.PrintAllowed = true
	got.Description = "Updated description"
	updated, err := d.UpdateIRMTemplate(got)
	mustNoErr(t, "UpdateIRMTemplate", err)
	wantEq(t, "UpdateIRMTemplate ok", updated, true)

	reloaded, ok, err := d.GetIRMTemplate(id)
	mustNoErr(t, "GetIRMTemplate after update", err)
	wantEq(t, "reloaded found", ok, true)
	wantEq(t, "updated PrintAllowed", reloaded.PrintAllowed, true)
	wantEq(t, "updated Description", reloaded.Description, "Updated description")

	deleted, err := d.DeleteIRMTemplate(id)
	mustNoErr(t, "DeleteIRMTemplate", err)
	wantEq(t, "DeleteIRMTemplate ok", deleted, true)

	after, err := d.ListIRMTemplates()
	mustNoErr(t, "ListIRMTemplates", err)
	wantEq(t, "templates after delete", len(after), 0)
}

func assertInvalidIRMTemplateCreate(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []IRMTemplate{
		{Name: "   ", Enabled: true},
		{Name: "NegExpiry", ContentExpiryDays: -1, Enabled: true},
		{Name: "BadUUID", TemplateUUID: "not a uuid!", Enabled: true},
	}
	for i := range bad {
		id, err := d.CreateIRMTemplate(bad[i])
		if err == nil || id != 0 {
			t.Errorf("CreateIRMTemplate accepted invalid case %d (%+v)", i, bad[i])
		}
	}
}

func TestIRMTemplateMaxActiveCap(t *testing.T) {
	d := freshSQL(t)
	for i := range MaxActiveIRMTemplates {
		tid, err := d.CreateIRMTemplate(IRMTemplate{
			Name:    fmt.Sprintf("Template-%02d", i+1),
			Enabled: true,
		})
		mustNoErr(t, fmt.Sprintf("create enabled template %d", i+1), err)
		if tid <= 0 {
			t.Fatalf("expected positive template id, got %d", tid)
		}
	}
	overID, err := d.CreateIRMTemplate(IRMTemplate{
		Name:    "Template-Over",
		Enabled: true,
	})
	if err == nil || overID != 0 {
		t.Fatalf("expected error exceeding %d enabled templates, got id=%d err=%v", MaxActiveIRMTemplates, overID, err)
	}
	disabledID, err := d.CreateIRMTemplate(IRMTemplate{
		Name:    "Template-Disabled",
		Enabled: false,
	})
	mustNoErr(t, "create disabled template above cap", err)
	enabled, err := d.ListEnabledIRMTemplates()
	mustNoErr(t, "ListEnabledIRMTemplates", err)
	wantEq(t, "enabled count", len(enabled), MaxActiveIRMTemplates)

	ok, err := d.UpdateIRMTemplate(IRMTemplate{
		ID:      disabledID,
		Name:    "Template-Disabled",
		Enabled: true,
	})
	if err == nil || ok {
		t.Fatalf("expected error enabling template when cap reached, got ok=%v err=%v", ok, err)
	}
}
