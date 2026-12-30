package directory

import (
	"database/sql"
	"testing"
	"time"

	"hermex/internal/browserreport"
	"hermex/internal/tlsech"
)

func assertInvalidTransportBounds(t *testing.T, d *SQLDirectory, def TransportSecuritySettings) {
	t.Helper()
	bad := def
	bad.NELMaxAge = 10
	if err := d.SetTransportSecuritySettings(bad); err == nil {
		t.Fatal("expected invalid nel_max_age rejected")
	}
	bad = def
	bad.ECHPublicName = "https://bad.test"
	if err := d.SetTransportSecuritySettings(bad); err == nil {
		t.Fatal("expected invalid ech_public_name rejected")
	}
}

func assertTransportRoundTrip(t *testing.T, d *SQLDirectory, def TransportSecuritySettings) {
	t.Helper()
	want := def
	want.HTTP3Enabled = true
	want.ECHEnabled = true
	want.ECHPublicName = "mail.example.test"
	want.NELSuccessFraction = 0.25
	want.ReportRetentionDays = 14
	mustNoErr(t, "SetTransportSecuritySettings", d.SetTransportSecuritySettings(want))
	got, found, err := d.GetTransportSecuritySettings()
	mustNoErr(t, "GetTransportSecuritySettings saved", err)
	if !found || !got.HTTP3Enabled || !got.ECHEnabled || got.ECHPublicName != "mail.example.test" || got.ReportRetentionDays != 14 {
		t.Fatalf("settings round-trip mismatch: %+v", got)
	}
}

func TestTransportSecuritySettingsValidation(t *testing.T) {
	// Source: HTTP/3, ECH, and browser reporting settings bounds.
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected db handle")
	}
	resetTransportSecurityTables(t, db)
	def, found, err := d.GetTransportSecuritySettings()
	mustNoErr(t, "GetTransportSecuritySettings default", err)
	if found || def.HTTP3Enabled || def.ECHEnabled || !def.CSPReportEnabled || !def.NELEnabled {
		t.Fatalf("unexpected default settings: found=%v %+v", found, def)
	}
	assertInvalidTransportBounds(t, d, def)
	assertTransportRoundTrip(t, d, def)
}

func assertECHRotationFlow(t *testing.T, d *SQLDirectory) {
	t.Helper()
	g1, err := tlsech.GenerateKey(1, "mail.example.test")
	mustNoErr(t, "GenerateKey 1", err)
	id1, err := d.RotateECHKey(ECHKey{
		ConfigID: g1.ConfigID, PublicName: g1.PublicName, KEMID: g1.KEMID,
		ConfigListB64: g1.ConfigListB64, PrivateKeyB64: g1.PrivateKeyB64,
	})
	mustNoErr(t, "RotateECHKey 1", err)
	g2, err := tlsech.GenerateKey(2, "mail.example.test")
	mustNoErr(t, "GenerateKey 2", err)
	_, err = d.RotateECHKey(ECHKey{
		ConfigID: g2.ConfigID, PublicName: g2.PublicName, KEMID: g2.KEMID,
		ConfigListB64: g2.ConfigListB64, PrivateKeyB64: g2.PrivateKeyB64,
	})
	mustNoErr(t, "RotateECHKey 2", err)
	active, err := d.ListActiveECHKeys()
	mustNoErr(t, "ListActiveECHKeys", err)
	if len(active) != 2 || active[0].ConfigID != 2 || !active[0].SendAsRetry || active[1].Status != "retiring" || active[1].SendAsRetry {
		t.Fatalf("unexpected ECH rotation state: %+v", active)
	}
	deleted, err := d.DeleteECHKey(id1)
	mustNoErr(t, "DeleteECHKey", err)
	if !deleted {
		t.Fatal("expected old ECH key deleted")
	}
}

func assertBrowserReportsFlow(t *testing.T, d *SQLDirectory) {
	t.Helper()
	now := time.Now().UnixMilli()
	oldTs := now - int64(40*24*time.Hour/time.Millisecond)
	mustNoErr(t, "Record CSP", d.RecordBrowserSecurityReport(BrowserSecurityReport{
		Kind: browserreport.KindCSP, Host: "mail.example.test", DocumentURI: "https://mail.example.test/",
		BlockedURI: "inline", EffectiveDirective: "script-src", RawJSON: `{}`, CreatedAt: now,
	}))
	mustNoErr(t, "Record NEL old", d.RecordBrowserSecurityReport(BrowserSecurityReport{
		Kind: browserreport.KindNEL, Host: "mail.example.test", NELType: "tcp.timed_out", RawJSON: `{}`, CreatedAt: oldTs,
	}))
	if err := d.RecordBrowserSecurityReport(BrowserSecurityReport{Kind: "bogus", Host: "mail.example.test", RawJSON: `{}`}); err == nil {
		t.Fatal("expected invalid report kind rejected")
	}
	pruned, err := d.PruneBrowserSecurityReports(now - int64(30*24*time.Hour/time.Millisecond))
	mustNoErr(t, "PruneBrowserSecurityReports", err)
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1", pruned)
	}
	rows, err := d.ListBrowserSecurityReports(BrowserSecurityReportFilter{Kind: browserreport.KindCSP, Limit: 10})
	mustNoErr(t, "ListBrowserSecurityReports", err)
	if len(rows) != 1 || rows[0].BlockedURI != "inline" {
		t.Fatalf("unexpected CSP rows: %+v", rows)
	}
	sum, err := d.SummarizeBrowserSecurityReports(now - 60000)
	mustNoErr(t, "SummarizeBrowserSecurityReports", err)
	if sum.Total != 1 || sum.CSPCount != 1 || sum.NELCount != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestECHKeysAndBrowserSecurityReportsLifecycle(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("expected db handle")
	}
	resetTransportSecurityTables(t, db)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	assertECHRotationFlow(t, d)
	assertBrowserReportsFlow(t, d)
}

func resetTransportSecurityTables(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, tbl := range []string{"browser_security_reports", "ech_keys", "transport_security_settings"} {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatalf("clean %s: %v", tbl, err)
		}
	}
}
