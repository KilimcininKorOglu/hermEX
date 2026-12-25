package directory

import "testing"

func TestMobileConfigSettingsAndDomainToggle(t *testing.T) {
	d, db := freshDirectory(t)
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close db: %v", err)
		}
	}()
	assertMobileConfigSettingsPersist(t, d)
	domID := mustCreateDomain(t, d, t.TempDir(), "mc.test")
	assertMobileConfigDefaultAndNilUpdate(t, d, domID)
	assertMobileConfigDisable(t, d, domID)
}

func assertMobileConfigSettingsPersist(t *testing.T, d *SQLDirectory) {
	t.Helper()
	cfg, found, err := d.GetMobileConfigSettings()
	if err != nil {
		t.Fatalf("GetMobileConfigSettings default: %v", err)
	}
	if cfg.AllowUnsigned {
		t.Fatalf("expected default AllowUnsigned=false, found=%t cfg=%+v", found, cfg)
	}
	if err := d.SetMobileConfigSettings(MobileConfigSettings{AllowUnsigned: true}); err != nil {
		t.Fatalf("SetMobileConfigSettings: %v", err)
	}
	cfg, found, err = d.GetMobileConfigSettings()
	if err != nil || !found || !cfg.AllowUnsigned {
		t.Fatalf("expected persisted AllowUnsigned=true, found=%t cfg=%+v err=%v", found, cfg, err)
	}
}

func assertMobileConfigDefaultAndNilUpdate(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	dd, ok, err := d.GetDomain(domID)
	if err != nil || !ok || !dd.MobileConfigEnabled {
		t.Fatalf("expected new domain MobileConfigEnabled=true, ok=%t dd=%+v err=%v", ok, dd, err)
	}
	if ok, err := d.UpdateDomain(domID, DomainUpdate{Title: "Keep MC"}); err != nil || !ok {
		t.Fatalf("UpdateDomain nil MobileConfigEnabled: ok=%t err=%v", ok, err)
	}
	dd, ok, err = d.GetDomain(domID)
	if err != nil || !ok || !dd.MobileConfigEnabled {
		t.Fatalf("expected nil update to preserve MobileConfigEnabled=true, dd=%+v err=%v", dd, err)
	}
}

func assertMobileConfigDisable(t *testing.T, d *SQLDirectory, domID int64) {
	t.Helper()
	off := false
	if ok, err := d.UpdateDomain(domID, DomainUpdate{Title: "Disable MC", MobileConfigEnabled: &off}); err != nil || !ok {
		t.Fatalf("UpdateDomain false: ok=%t err=%v", ok, err)
	}
	list, err := d.ListDomains()
	if err != nil || len(list) != 1 || list[0].MobileConfigEnabled {
		t.Fatalf("expected ListDomains MobileConfigEnabled=false, list=%+v err=%v", list, err)
	}
}
