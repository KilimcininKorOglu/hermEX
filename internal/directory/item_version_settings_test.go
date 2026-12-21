package directory

import "testing"

func TestItemVersionSettingsLifecycleAndValidation(t *testing.T) {
	d, db := freshDirectory(t)
	for pass := range 2 {
		if pass == 0 {
			if _, err := db.Exec(`DELETE FROM item_version_settings`); err != nil {
				t.Fatalf("reset item_version_settings: %v", err)
			}
		}
		res, err := db.Exec(`DELETE FROM schema_migrations WHERE version >= 151`)
		mustNoErr(t, "unmark migration 151", err)
		rows, err := res.RowsAffected()
		mustNoErr(t, "count unmarked migration 151 rows", err)
		wantEq(t, "migration 151 unmarked", rows >= 1, true)
		mustNoErr(t, "apply migration 151", d.EnsureSchema())
		if pass == 0 {
			cfg, found, gErr := d.GetItemVersionSettings()
			mustNoErr(t, "GetItemVersionSettings seeded", gErr)
			wantEq(t, "seeded found", found, true)
			wantEq(t, "seeded enabled", cfg.Enabled, true)
			wantEq(t, "seeded include_personal", cfg.IncludePersonal, false)
			wantEq(t, "seeded require_lock", cfg.RequireLock, false)
			wantEq(t, "seeded max revisions", cfg.MaxRevisionsPerItem, DefaultMaxItemRevisions)
			wantEq(t, "seeded retention days", cfg.RetentionDays, DefaultItemVersionRetDays)
		}
	}

	mustNoErr(t, "SetItemVersionSettings custom", d.SetItemVersionSettings(ItemVersionSettings{
		Enabled:             true,
		IncludePersonal:     true,
		RequireLock:         true,
		MaxRevisionsPerItem: 25,
		RetentionDays:       30,
	}))
	cfg, found, err := d.GetItemVersionSettings()
	mustNoErr(t, "GetItemVersionSettings after save", err)
	wantEq(t, "saved found", found, true)
	wantEq(t, "saved include_personal", cfg.IncludePersonal, true)
	wantEq(t, "saved require_lock", cfg.RequireLock, true)
	wantEq(t, "saved max revisions", cfg.MaxRevisionsPerItem, 25)
	wantEq(t, "saved retention days", cfg.RetentionDays, 30)

	if bad := d.SetItemVersionSettings(ItemVersionSettings{MaxRevisionsPerItem: 999}); bad == nil {
		t.Fatal("expected max_revisions_per_item upper bound error")
	}
	if bad := d.SetItemVersionSettings(ItemVersionSettings{RetentionDays: -5}); bad == nil {
		t.Fatal("expected retention_days lower bound error")
	}
}
