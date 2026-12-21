package directory

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
)

func reapplyIRMMigration150(t *testing.T, d *SQLDirectory, db *sql.DB) {
	t.Helper()
	for pass := range 2 {
		res, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= 150`)
		mustNoErr(t, "unmark migration 150", err)
		rows, err := res.RowsAffected()
		mustNoErr(t, "count unmarked migration 150 rows", err)
		wantEq(t, "migration 150 unmarked", rows >= 1, true)
		mustNoErr(t, fmt.Sprintf("apply migration 150 pass %d", pass), d.EnsureSchema())
	}
}

func TestIRMSettingsAndTemplateLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	reapplyIRMMigration150(t, d, db)
	assertIRMSettingsRoundTrip(t, d)
	assertInvalidIRMTemplateCreate(t, d)
	assertBuiltinDoNotForwardProtected(t, d)
	assertCustomIRMTemplateCRUD(t, d)
}

func assertIRMSettingsRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cfg, found, err := d.GetIRMSettings()
	mustNoErr(t, "initial GetIRMSettings", err)
	wantEq(t, "initial irm found", found, false)
	wantEq(t, "initial irm enabled", cfg.Enabled, false)
	wantEq(t, "default external policy", cfg.ExternalPolicy, IRMExternalAllowHeaders)
	wantEq(t, "default classic enforce", cfg.EnforceIMAPPOP3JMAP, true)
	wantEq(t, "default watermark enabled", cfg.WatermarkEnabled, true)

	err = d.SetIRMSettings(IRMSettings{
		Enabled:             true,
		ExternalPolicy:      IRMExternalBlock,
		EnforceIMAPPOP3JMAP: false,
		WatermarkEnabled:    true,
		WatermarkText:       "{email} - {template}",
		WatermarkOpacity:    22,
	})
	mustNoErr(t, "SetIRMSettings custom", err)
	cfg, found, err = d.GetIRMSettings()
	mustNoErr(t, "GetIRMSettings after save", err)
	wantEq(t, "saved irm found", found, true)
	wantEq(t, "saved irm enabled", cfg.Enabled, true)
	wantEq(t, "saved external policy", cfg.ExternalPolicy, IRMExternalBlock)
	wantEq(t, "saved classic enforce", cfg.EnforceIMAPPOP3JMAP, false)
	wantEq(t, "saved watermark text", cfg.WatermarkText, "{email} - {template}")
	wantEq(t, "saved watermark opacity", cfg.WatermarkOpacity, 22)

	if badErr := d.SetIRMSettings(IRMSettings{ExternalPolicy: "invalid"}); badErr == nil {
		t.Fatal("expected invalid external_policy error")
	}
	if badErr := d.SetIRMSettings(IRMSettings{WatermarkOpacity: 99}); badErr == nil {
		t.Fatal("expected invalid watermark_opacity error")
	}
}

func assertBuiltinDoNotForwardProtected(t *testing.T, d *SQLDirectory) {
	t.Helper()
	builtin, ok, err := d.GetIRMTemplateByUUID(BuiltinDoNotForwardUUID)
	mustNoErr(t, "GetIRMTemplateByUUID builtin", err)
	wantEq(t, "builtin found", ok, true)
	wantEq(t, "builtin flag", builtin.IsBuiltin, true)
	wantEq(t, "builtin forward disallowed", builtin.ForwardAllowed, false)
	wantEq(t, "builtin reply allowed", builtin.ReplyAllowed, true)
	wantEq(t, "builtin export disallowed", builtin.ExportAllowed, false)

	deleted, delErr := d.DeleteIRMTemplate(builtin.ID)
	if !errors.Is(delErr, ErrBuiltinIRMTemplate) || deleted {
		t.Fatalf("expected ErrBuiltinIRMTemplate on delete, got deleted=%t err=%v", deleted, delErr)
	}
	builtin.TemplateUUID = "11111111-1111-4111-8111-111111111111"
	updated, updErr := d.UpdateIRMTemplate(builtin)
	mustNoErr(t, "UpdateIRMTemplate builtin keeps uuid", updErr)
	wantEq(t, "builtin updated", updated, true)
	reloaded, found, err := d.GetIRMTemplate(builtin.ID)
	mustNoErr(t, "reload builtin", err)
	wantEq(t, "builtin reload found", found, true)
	wantEq(t, "builtin uuid immutable", reloaded.TemplateUUID, BuiltinDoNotForwardUUID)
}

func assertCustomIRMTemplateCRUD(t *testing.T, d *SQLDirectory) {
	t.Helper()
	initial, err := d.ListIRMTemplates()
	mustNoErr(t, "initial ListIRMTemplates", err)

	id, err := d.CreateIRMTemplate(IRMTemplate{
		Name:              "Confidential",
		Description:       "Do not forward or print",
		ReplyAllowed:      true,
		ReplyAllAllowed:   true,
		ContentExpiryDays: 30,
		WatermarkEnabled:  true,
		WatermarkText:     "{email} CONFIDENTIAL",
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
	wantEq(t, "template watermark text", got.WatermarkText, "{email} CONFIDENTIAL")
	if !validIRMUUID(got.TemplateUUID) {
		t.Fatalf("generated UUID invalid: %q", got.TemplateUUID)
	}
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
	wantEq(t, "templates after delete", len(after), len(initial))
}

func assertInvalidIRMTemplateCreate(t *testing.T, d *SQLDirectory) {
	t.Helper()
	bad := []IRMTemplate{
		{Name: "   ", Enabled: true},
		{Name: "NegExpiry", ContentExpiryDays: -1, Enabled: true},
		{Name: "BadUUID", TemplateUUID: "not a uuid!", Enabled: true},
		{Name: "BadWM", WatermarkText: "line1\r\nline2", Enabled: true},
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
	existing, err := d.ListEnabledIRMTemplates()
	mustNoErr(t, "initial enabled templates", err)
	remaining := MaxActiveIRMTemplates - len(existing)
	for i := range remaining {
		tid, cErr := d.CreateIRMTemplate(IRMTemplate{
			Name:    fmt.Sprintf("Template-%02d", i+1),
			Enabled: true,
		})
		mustNoErr(t, fmt.Sprintf("create enabled template %d", i+1), cErr)
		if tid <= 0 {
			t.Fatalf("expected positive template id, got %d", tid)
		}
	}
	overID, err := d.CreateIRMTemplate(IRMTemplate{Name: "Template-Over", Enabled: true})
	if err == nil || overID != 0 {
		t.Fatalf("expected error exceeding %d enabled templates, got id=%d err=%v", MaxActiveIRMTemplates, overID, err)
	}
	disabledID, err := d.CreateIRMTemplate(IRMTemplate{Name: "Template-Disabled", Enabled: false})
	mustNoErr(t, "create disabled template above cap", err)
	enabled, err := d.ListEnabledIRMTemplates()
	mustNoErr(t, "ListEnabledIRMTemplates", err)
	wantEq(t, "enabled count", len(enabled), MaxActiveIRMTemplates)

	ok, err := d.UpdateIRMTemplate(IRMTemplate{ID: disabledID, Name: "Template-Disabled", Enabled: true})
	if err == nil || ok {
		t.Fatalf("expected error enabling template when cap reached, got ok=%v err=%v", ok, err)
	}
}
