package directory

import (
	"encoding/json"
	"testing"
)

func TestLMTPSettingsValidationAndRoundTrip(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	def, found, err := d.GetLMTPSettings()
	mustNoErr(t, "get default lmtp settings", err)
	wantEq(t, "default row absent", found, false)
	wantEq(t, "default enabled", def.Enabled, false)
	wantEq(t, "default auth_required", def.AuthRequired, true)
	wantEq(t, "default require_tls", def.RequireTLS, true)
	raw, err := json.Marshal(def.AllowedCIDRs)
	mustNoErr(t, "marshal empty cidrs", err)
	wantEq(t, "default allowed_cidrs JSON", string(raw), "[]")

	bad := def
	bad.AllowedCIDRs = []string{"not-a-cidr"}
	wantErr(t, "invalid cidr", d.SetLMTPSettings(bad))

	after, ok, err := d.GetLMTPSettings()
	mustNoErr(t, "re-read after invalid", err)
	wantEq(t, "row still absent", ok, false)
	wantEq(t, "enabled unchanged", after.Enabled, false)

	want := LMTPSettings{
		Enabled:      true,
		AuthRequired: false,
		RequireTLS:   false,
		AllowedCIDRs: []string{"127.0.0.1/32", "10.0.0.0/8", "127.0.0.1/32"},
	}
	mustNoErr(t, "save lmtp settings", d.SetLMTPSettings(want))
	got, ok, err := d.GetLMTPSettings()
	mustNoErr(t, "read saved lmtp settings", err)
	wantEq(t, "saved found", ok, true)
	wantEq(t, "saved enabled", got.Enabled, true)
	wantEq(t, "saved auth_required", got.AuthRequired, false)
	wantEq(t, "saved require_tls", got.RequireTLS, false)
	wantEq(t, "saved dedup cidr len", len(got.AllowedCIDRs), 2)
}
