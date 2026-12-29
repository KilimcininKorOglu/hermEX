package directory

import "testing"

// TestTLSRPTReportSettingsRoundTrip proves a fresh database defaults outbound
// TLS-RPT reporting to on (not found), and that toggling off and back on updates
// the single settings row.
func TestTLSRPTReportSettingsRoundTrip(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	if err := d.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	cleanTables(t, db)

	if s, found, err := d.GetTLSRPTReportSettings(); err != nil || found || !s.Enabled {
		t.Fatalf("Get on empty = %+v found %v err %v, want on and not found", s, found, err)
	}
	for _, want := range []bool{false, true} {
		if err := d.SetTLSRPTReportSettings(TLSRPTReportSettings{Enabled: want}); err != nil {
			t.Fatal(err)
		}
		got, found, err := d.GetTLSRPTReportSettings()
		if err != nil || !found || got.Enabled != want {
			t.Fatalf("Get after Set(%v) = %+v found %v err %v", want, got, found, err)
		}
	}
	wantRows(t, db, "tlsrpt settings rows after two saves", 1, `SELECT COUNT(*) FROM tlsrpt_report_settings`)
}
