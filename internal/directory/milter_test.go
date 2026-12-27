package directory

import (
	"encoding/json"
	"testing"
)

func TestMilterServerSettingsValidationAndRoundTrip(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)

	def, found, err := d.GetMilterServerSettings()
	mustNoErr(t, "get default milter settings", err)
	wantEq(t, "default row absent", found, false)
	wantEq(t, "default enabled", def.Enabled, false)
	wantEq(t, "default antispam", def.RunAntispam, true)
	raw, err := json.Marshal(def.AllowedCIDRs)
	mustNoErr(t, "marshal empty cidrs", err)
	wantEq(t, "default allowed_cidrs JSON", string(raw), "[]")

	bad := def
	bad.AllowedCIDRs = []string{"not-a-cidr"}
	wantErr(t, "invalid cidr", d.SetMilterServerSettings(bad))

	after, ok, err := d.GetMilterServerSettings()
	mustNoErr(t, "re-read after invalid", err)
	wantEq(t, "row still absent", ok, false)
	wantEq(t, "enabled unchanged", after.Enabled, false)

	want := MilterServerSettings{
		Enabled:           true,
		AllowedCIDRs:      []string{"127.0.0.1/32", "10.0.0.0/8", "127.0.0.1/32"},
		RunAntispam:       true,
		RunAntivirus:      false,
		RunDLP:            true,
		RunAntiBEC:        false,
		RunTransportRules: true,
	}
	mustNoErr(t, "save milter settings", d.SetMilterServerSettings(want))
	got, ok, err := d.GetMilterServerSettings()
	mustNoErr(t, "read saved milter settings", err)
	wantEq(t, "saved found", ok, true)
	wantEq(t, "saved enabled", got.Enabled, true)
	wantEq(t, "saved antivirus", got.RunAntivirus, false)
	wantEq(t, "saved antibec", got.RunAntiBEC, false)
	wantEq(t, "saved dedup cidr len", len(got.AllowedCIDRs), 2)
}

func TestMilterFiltersCRUDAndValidation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)

	empty, err := d.ListMilterFilters()
	mustNoErr(t, "list empty filters", err)
	rawEmpty, err := json.Marshal(empty)
	mustNoErr(t, "marshal empty filters", err)
	wantEq(t, "empty filters JSON", string(rawEmpty), "[]")

	assertInvalidMilterFilters(t, d)

	low, err := d.CreateMilterFilter(MilterFilterInput{
		Name: "opendmarc", Network: "tcp", Address: "127.0.0.1:8893",
		Priority: 20, TimeoutMS: 3000, FailMode: MilterFailTempfail,
		ApplyInbound: true, Enabled: true, AllowedActions: []string{"add_header", "ADD_HEADER"},
	})
	mustNoErr(t, "create low priority filter", err)
	wantEq(t, "dedup actions len", len(low.AllowedActions), 1)

	high, err := d.CreateMilterFilter(MilterFilterInput{
		Name: "rspamd", Network: "unix", Address: "/run/rspamd/milter.sock",
		Priority: 10, TimeoutMS: 5000, FailMode: MilterFailClosed,
		ApplyInbound: true, ApplySubmission: true, Enabled: true,
		AllowedActions: []string{"add_header", "quarantine"},
	})
	mustNoErr(t, "create high priority filter", err)

	list, err := d.ListMilterFilters()
	mustNoErr(t, "list ordered filters", err)
	wantEq(t, "list len", len(list), 2)
	wantEq(t, "first filter priority 10", list[0].ID, high.ID)
	wantEq(t, "second filter priority 20", list[1].ID, low.ID)

	upd, found, err := d.UpdateMilterFilter(low.ID, MilterFilterInput{
		Name: "opendmarc-v2", Network: "tcp", Address: "127.0.0.1:8894",
		Priority: 5, TimeoutMS: 4000, FailMode: MilterFailOpen,
		ApplyInbound: true, Enabled: false, AllowedActions: []string{"add_header"},
	})
	mustNoErr(t, "update filter", err)
	wantEq(t, "update found", found, true)
	wantEq(t, "updated name", upd.Name, "opendmarc-v2")
	wantEq(t, "updated enabled", upd.Enabled, false)

	delOK, err := d.DeleteMilterFilter(high.ID)
	mustNoErr(t, "delete filter", err)
	wantEq(t, "deleted", delOK, true)
	delMiss, err := d.DeleteMilterFilter(high.ID)
	mustNoErr(t, "delete missing filter", err)
	wantEq(t, "missing delete false", delMiss, false)
}

func assertInvalidMilterFilters(t *testing.T, d *SQLDirectory) {
	t.Helper()
	badCases := []struct {
		label string
		in    MilterFilterInput
	}{
		{"bad name", MilterFilterInput{Name: "bad name!", Network: "tcp", Address: "127.0.0.1:1234"}},
		{"bad network", MilterFilterInput{Name: "f1", Network: "udp", Address: "127.0.0.1:1234"}},
		{"bad tcp port", MilterFilterInput{Name: "f1", Network: "tcp", Address: "127.0.0.1:99999"}},
		{"relative unix", MilterFilterInput{Name: "f1", Network: "unix", Address: "var/run/m.sock"}},
		{"traversal unix", MilterFilterInput{Name: "f1", Network: "unix", Address: "/run/../etc/m.sock"}},
		{"bad timeout", MilterFilterInput{Name: "f1", Network: "tcp", Address: "127.0.0.1:1234", TimeoutMS: 10}},
		{"bad priority", MilterFilterInput{Name: "f1", Network: "tcp", Address: "127.0.0.1:1234", Priority: -1}},
		{"bad fail mode", MilterFilterInput{Name: "f1", Network: "tcp", Address: "127.0.0.1:1234", FailMode: "panic"}},
		{"bad action", MilterFilterInput{Name: "f1", Network: "tcp", Address: "127.0.0.1:1234", AllowedActions: []string{"rm_rf"}}},
	}
	for _, tc := range badCases {
		_, err := d.CreateMilterFilter(tc.in)
		wantErr(t, tc.label, err)
	}
}
