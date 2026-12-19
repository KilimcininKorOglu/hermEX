package directory

import "testing"

func TestUnsubscribeSettingsValidation(t *testing.T) {
	def := DefaultUnsubscribeSettings()
	if err := ValidateUnsubscribeSettings(def); err != nil {
		t.Fatalf("default settings invalid: %v", err)
	}
	badTimeout := def
	badTimeout.HTTPTimeoutSec = 1
	if err := ValidateUnsubscribeSettings(badTimeout); err == nil {
		t.Fatal("expected rejection for http_timeout_sec below minimum")
	}
	badTimeout.HTTPTimeoutSec = 60
	if err := ValidateUnsubscribeSettings(badTimeout); err == nil {
		t.Fatal("expected rejection for http_timeout_sec above maximum")
	}
	badScan := def
	badScan.MaxScanMessages = 50
	if err := ValidateUnsubscribeSettings(badScan); err == nil {
		t.Fatal("expected rejection for max_scan_messages below minimum")
	}
	badScan.MaxScanMessages = 50000
	if err := ValidateUnsubscribeSettings(badScan); err == nil {
		t.Fatal("expected rejection for max_scan_messages above maximum")
	}
}

func TestUnsubscribeSettingsRoundTrip(t *testing.T) {
	dir := setupWebhookTestDir(t)
	cleanUnsubscribeSettingsTable(t, dir)
	t.Cleanup(func() { cleanUnsubscribeSettingsTable(t, dir) })

	def, found, err := dir.GetUnsubscribeSettings()
	if err != nil || found {
		t.Fatalf("GetUnsubscribeSettings default = (%+v, %v, %v)", def, found, err)
	}
	if !def.Enabled || !def.RequireDKIM || def.AllowInternalHTTP {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	want := UnsubscribeSettings{
		Enabled:           true,
		AllowOneClickHTTP: true,
		AllowMailto:       false,
		RequireDKIM:       false,
		HTTPTimeoutSec:    15,
		MaxScanMessages:   3500,
		AllowInternalHTTP: true,
	}
	if err := dir.SetUnsubscribeSettings(want); err != nil {
		t.Fatalf("SetUnsubscribeSettings: %v", err)
	}
	got, found, err := dir.GetUnsubscribeSettings()
	if err != nil || !found {
		t.Fatalf("GetUnsubscribeSettings after save = (%+v, %v, %v)", got, found, err)
	}
	assertUnsubscribeSettingsEqual(t, got, want)
}

func cleanUnsubscribeSettingsTable(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	if _, err := dir.db.Exec(`DELETE FROM unsubscribe_settings`); err != nil {
		t.Fatalf("clean unsubscribe_settings: %v", err)
	}
}

func assertUnsubscribeSettingsEqual(t *testing.T, got, want UnsubscribeSettings) {
	t.Helper()
	if got.Enabled != want.Enabled || got.AllowOneClickHTTP != want.AllowOneClickHTTP ||
		got.AllowMailto != want.AllowMailto || got.RequireDKIM != want.RequireDKIM ||
		got.HTTPTimeoutSec != want.HTTPTimeoutSec || got.MaxScanMessages != want.MaxScanMessages ||
		got.AllowInternalHTTP != want.AllowInternalHTTP || got.UpdatedAt <= 0 {
		t.Fatalf("round-trip mismatch: got=%+v want=%+v", got, want)
	}
}
