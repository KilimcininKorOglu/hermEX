package directory

import "testing"

func TestCleanupWebmail2HealthTargetsMigration(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema initial", d.EnsureSchema())
	cleanTables(t, db)

	if _, err := db.Exec(`INSERT INTO health_targets (name, url) VALUES ('webmail2', 'http://127.0.0.1:8704/healthz'), ('webmail', 'http://127.0.0.1:8704/healthz')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE status_components SET targets_csv = 'webmail,webmail2' WHERE slug = 'webmail'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = 180`); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, "re-run migration 0180 (duplicate case)", d.EnsureSchema())

	targets, err := d.ListHealthTargets()
	mustNoErr(t, "list health targets", err)
	wantEq(t, "only webmail remains", len(targets), 1)
	wantEq(t, "remaining target name", targets[0].Name, "webmail")

	var csv string
	mustNoErr(t, "read webmail status component", db.QueryRow(`SELECT targets_csv FROM status_components WHERE slug = 'webmail'`).Scan(&csv))
	wantEq(t, "status component targets_csv", csv, "webmail")

	if _, err := db.Exec(`DELETE FROM health_targets`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO health_targets (name, url) VALUES ('webmail2', 'http://127.0.0.1:8704/healthz')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = 180`); err != nil {
		t.Fatal(err)
	}
	mustNoErr(t, "re-run migration 0180 (rename-only case)", d.EnsureSchema())

	targets, err = d.ListHealthTargets()
	mustNoErr(t, "list health targets after rename", err)
	wantEq(t, "renamed target count", len(targets), 1)
	wantEq(t, "renamed target name", targets[0].Name, "webmail")
}
