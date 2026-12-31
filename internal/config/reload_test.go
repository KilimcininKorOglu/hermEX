package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return p
}

func TestReloadSafeAndRestartRequiredFields(t *testing.T) {
	baseJSON := `{
		"database_dsn": "user:pass@tcp(127.0.0.1:3306)/email",
		"data_dir": "/data/mailboxes",
		"imap_addr": ":143",
		"log_level": "info"
	}`
	p := writeTempConfig(t, baseJSON)
	cur, err := Load(p)
	if err != nil {
		t.Fatalf("Load base: %v", err)
	}

	updatedJSON := `{
		"database_dsn": "other:secret@tcp(10.0.0.2:3306)/email",
		"data_dir": "/data/mailboxes",
		"imap_addr": ":1143",
		"log_level": "debug",
		"tls_cert": "/etc/ssl/a.pem",
		"tls_key": "/etc/ssl/a.key",
		"read_replica_dsn": "rep:rep@tcp(127.0.0.1:3307)/email"
	}`
	if err := os.WriteFile(p, []byte(updatedJSON), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	res, err := Reload(p, cur)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	wantSafe := []string{"log_level", "read_replica_dsn", "tls_cert", "tls_key"}
	if !reflect.DeepEqual(res.ChangedSafe, wantSafe) {
		t.Fatalf("ChangedSafe = %v, want %v", res.ChangedSafe, wantSafe)
	}
	wantRestart := []string{"database_dsn", "imap_addr"}
	if !reflect.DeepEqual(res.RestartRequired, wantRestart) {
		t.Fatalf("RestartRequired = %v, want %v", res.RestartRequired, wantRestart)
	}
	if res.Config.LogLevel != "debug" || res.Config.TLSCert != "/etc/ssl/a.pem" {
		t.Fatalf("safe fields not merged: %+v", res.Config)
	}
	if res.Config.DatabaseDSN != cur.DatabaseDSN || res.Config.IMAPAddr != cur.IMAPAddr {
		t.Fatalf("restart-required fields must remain unchanged: got %q / %q", res.Config.DatabaseDSN, res.Config.IMAPAddr)
	}
}

func TestLoadRejectsInvalidReloadableFields(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"bad log level", `{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/d","log_level":"verbose"}`},
		{"orphan tls_cert", `{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/d","tls_cert":"/a.pem"}`},
		{"orphan tls_key", `{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/d","tls_key":"/a.key"}`},
		{"bad replica dsn", `{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/d","read_replica_dsn":"not-a-valid-dsn"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTempConfig(t, tc.body)
			if _, err := Load(p); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
