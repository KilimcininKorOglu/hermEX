package directory

import (
	"database/sql"
	"strings"
	"testing"
)

func TestGeoIPUpdateSettingsEncryptionValidationAndStatus(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanTables(t, db)
	assertEmptyGeoIPDefaults(t, d)
	assertGeoIPRejections(t, d)
	assertGeoIPKeyWrapped(t, db, d)
	assertGeoIPPodStatuses(t, d)
}

func assertEmptyGeoIPDefaults(t *testing.T, d *SQLDirectory) {
	t.Helper()
	def, found, err := d.GetGeoIPUpdateSettings()
	if err != nil || found || def.Enabled || def.SourceMode != "maxmind" {
		t.Fatalf("empty GetGeoIPUpdateSettings = (%+v, %v, %v)", def, found, err)
	}
}

func assertGeoIPKeyWrapped(t *testing.T, db *sql.DB, d *SQLDirectory) {
	t.Helper()
	in := GeoIPUpdateSettings{
		Enabled:       true,
		SourceMode:    "maxmind",
		EditionID:     "GeoLite2-City",
		AccountID:     "99999",
		LicenseKey:    "my-super-secret-mm-key",
		IntervalHours: 24,
	}
	if err := d.SetGeoIPUpdateSettings(in); err != nil {
		t.Fatalf("SetGeoIPUpdateSettings: %v", err)
	}
	var rawEnc string
	if err := db.QueryRow(`SELECT license_key_enc FROM geoip_update_settings WHERE id = 1`).Scan(&rawEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawEnc, "enc:v1:") || strings.Contains(rawEnc, "my-super-secret-mm-key") {
		t.Fatalf("license key not encrypted at rest: %q", rawEnc)
	}
	got, found, err := d.GetGeoIPUpdateSettings()
	if err != nil || !found || !got.HasLicenseKey || got.LicenseKey != "my-super-secret-mm-key" {
		t.Fatalf("GetGeoIPUpdateSettings = (%+v, %v, %v)", got, found, err)
	}
}

func assertGeoIPPodStatuses(t *testing.T, d *SQLDirectory) {
	t.Helper()
	if err := d.UpsertGeoIPUpdateStatus(GeoIPUpdateStatus{NodeID: 1, TargetPath: "/tmp/pod1.mmdb", LastAttemptAt: 200}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertGeoIPUpdateStatus(GeoIPUpdateStatus{NodeID: 0, TargetPath: "/tmp/pod0.mmdb", LastAttemptAt: 100, LastSuccessAt: 100, LastSizeBytes: 512}); err != nil {
		t.Fatal(err)
	}
	list, err := d.ListGeoIPUpdateStatuses()
	if err != nil || len(list) != 2 || list[0].NodeID != 0 || list[1].NodeID != 1 {
		t.Fatalf("ListGeoIPUpdateStatuses = (%+v, %v)", list, err)
	}
}

func assertGeoIPRejections(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cases := []GeoIPUpdateSettings{
		{Enabled: true, SourceMode: "custom_url", CustomURL: "https://example.com/a.mmdb"},
		{Enabled: true, SourceMode: "custom_url", CustomURL: "http://127.0.0.1/a.mmdb", ExpectedSHA256: strings.Repeat("a", 64)},
		{Enabled: false, SourceMode: "custom_url", ExpectedSHA256: "bad-hex"},
		{Enabled: true, SourceMode: "maxmind", EditionID: "GeoLite2-City", AccountID: "1"},
	}
	for i := range cases {
		if err := d.SetGeoIPUpdateSettings(cases[i]); err == nil {
			t.Fatalf("case %d (%+v): expected validation error", i, cases[i])
		}
	}
}
