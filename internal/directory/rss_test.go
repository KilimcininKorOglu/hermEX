package directory

import "testing"

func TestRSSSettingsValidation(t *testing.T) {
	def := DefaultRSSSettings()
	if err := ValidateRSSSettings(def); err != nil {
		t.Fatalf("DefaultRSSSettings invalid: %v", err)
	}
	badTimeout := def
	badTimeout.HTTPTimeoutSec = 1
	if err := ValidateRSSSettings(badTimeout); err == nil {
		t.Fatal("expected error for http_timeout_sec=1")
	}
	badDefault := def
	badDefault.DefaultRefreshSec = def.MinRefreshSec - 1
	if err := ValidateRSSSettings(badDefault); err == nil {
		t.Fatal("expected error when default_refresh_sec < min_refresh_sec")
	}
	badBytes := def
	badBytes.MaxFeedBytes = 1024
	if err := ValidateRSSSettings(badBytes); err == nil {
		t.Fatal("expected error for max_feed_bytes=1024")
	}
	badFeeds := def
	badFeeds.MaxFeedsPerUser = 0
	if err := ValidateRSSSettings(badFeeds); err == nil {
		t.Fatal("expected error for max_feeds_per_user=0")
	}
	badItems := def
	badItems.MaxItemsPerFeed = 2
	if err := ValidateRSSSettings(badItems); err == nil {
		t.Fatal("expected error for max_items_per_feed=2")
	}
}

func TestRSSSettingsRoundTrip(t *testing.T) {
	dir := NewSQL(openTestDB(t))
	cleanRSSSettingsTable(t, dir)
	t.Cleanup(func() { cleanRSSSettingsTable(t, dir) })

	def, found, err := dir.GetRSSSettings()
	if err != nil || found || !def.Enabled || def.AllowInternalHTTP {
		t.Fatalf("GetRSSSettings default = (%+v, %v, %v)", def, found, err)
	}
	want := RSSSettings{
		Enabled:           false,
		AllowInternalHTTP: true,
		HTTPTimeoutSec:    15,
		MinRefreshSec:     120,
		DefaultRefreshSec: 1800,
		MaxFeedBytes:      2 * 1024 * 1024,
		MaxFeedsPerUser:   12,
		MaxItemsPerFeed:   80,
	}
	if err := dir.SetRSSSettings(want); err != nil {
		t.Fatalf("SetRSSSettings: %v", err)
	}
	got, found, err := dir.GetRSSSettings()
	if err != nil || !found {
		t.Fatalf("GetRSSSettings after save = (%+v, %v, %v)", got, found, err)
	}
	assertRSSSettingsEqual(t, got, want)
}

func cleanRSSSettingsTable(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	if _, err := dir.db.Exec(`DELETE FROM rss_settings`); err != nil {
		t.Fatalf("clean rss_settings: %v", err)
	}
}

func assertRSSSettingsEqual(t *testing.T, got, want RSSSettings) {
	t.Helper()
	if got.Enabled != want.Enabled || got.AllowInternalHTTP != want.AllowInternalHTTP ||
		got.HTTPTimeoutSec != want.HTTPTimeoutSec || got.MinRefreshSec != want.MinRefreshSec ||
		got.DefaultRefreshSec != want.DefaultRefreshSec || got.MaxFeedBytes != want.MaxFeedBytes ||
		got.MaxFeedsPerUser != want.MaxFeedsPerUser || got.MaxItemsPerFeed != want.MaxItemsPerFeed {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
