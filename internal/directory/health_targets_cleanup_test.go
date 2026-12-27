package directory

import (
	"database/sql"
	"os"
	"strings"
	"testing"
)

func execSQLFileStatements(t *testing.T, db *sql.DB, relPath string) {
	t.Helper()
	raw, err := os.ReadFile(relPath)
	mustNoErr(t, "read sql file "+relPath, err)
	for _, part := range strings.Split(string(raw), ";") {
		stmt := strings.TrimSpace(part)
		if stmt == "" {
			continue
		}
		if _, execErr := db.Exec(stmt); execErr != nil {
			t.Fatalf("exec %s: %v", stmt, execErr)
		}
	}
}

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
	execSQLFileStatements(t, db, "migrations/0180_cleanup_webmail2_targets.sql")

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
	execSQLFileStatements(t, db, "migrations/0180_cleanup_webmail2_targets.sql")

	targets, err = d.ListHealthTargets()
	mustNoErr(t, "list health targets after rename", err)
	wantEq(t, "renamed target count", len(targets), 1)
	wantEq(t, "renamed target name", targets[0].Name, "webmail")
}
