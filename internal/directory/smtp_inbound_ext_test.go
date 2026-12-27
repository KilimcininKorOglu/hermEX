package directory

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSMTPInboundRelaySettingsAndValidation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)

	base := NormalizeRelaySettings(RelaySettings{
		BackoffSeconds: 300,
		MaxAttempts:    10,
	})
	rawKws, err := json.Marshal(base.NoSolicitingKeywords)
	mustNoErr(t, "marshal keywords", err)
	wantEq(t, "default keywords empty JSON", string(rawKws), "[]")
	wantEq(t, "default rrvs enabled", base.IsRRVSEnabled(), true)
	wantEq(t, "default rrvs reject unknown", base.RRVSRejectUnknown, false)
	wantEq(t, "default no soliciting disabled", base.NoSolicitingEnabled, false)
	wantEq(t, "default greet pause 0", base.GreetPauseMS, 0)

	assertInvalidSMTPInboundSettings(t, d, base)

	rrvsOff := false
	want := base
	want.RRVSEnabled = &rrvsOff
	want.RRVSRejectUnknown = true
	want.NoSolicitingEnabled = true
	want.NoSolicitingKeywords = []string{"com.example:ADV", "org.test:BULK", "com.example:ADV"}
	want.XClientTrustedCIDRs = []string{"127.0.0.1/32", "10.0.0.0/8"}
	want.XClientAllowLogin = true
	want.GreetPauseMS = 2500
	want.GreetPauseExemptCIDRs = []string{"127.0.0.1/32"}
	mustNoErr(t, "save relay inbound settings", d.SetRelaySettings(want))

	got, found, err := d.GetRelaySettings()
	mustNoErr(t, "get relay inbound settings", err)
	wantEq(t, "found", found, true)
	wantEq(t, "rrvs disabled", got.IsRRVSEnabled(), false)
	wantEq(t, "rrvs reject unknown", got.RRVSRejectUnknown, true)
	wantEq(t, "no soliciting enabled", got.NoSolicitingEnabled, true)
	wantEq(t, "dedup keywords len", len(got.NoSolicitingKeywords), 2)
	wantEq(t, "xclient cidrs len", len(got.XClientTrustedCIDRs), 2)
	wantEq(t, "xclient allow login", got.XClientAllowLogin, true)
	wantEq(t, "greet pause ms", got.GreetPauseMS, 2500)
	wantEq(t, "greet pause exempt len", len(got.GreetPauseExemptCIDRs), 1)
}

func assertInvalidSMTPInboundSettings(t *testing.T, d *SQLDirectory, base RelaySettings) {
	t.Helper()
	badKW := base
	badKW.NoSolicitingKeywords = []string{"123bad"}
	wantErr(t, "keyword starting with digit", d.SetRelaySettings(badKW))

	longKW := base
	longKW.NoSolicitingKeywords = []string{strings.Repeat("a", 1001)}
	wantErr(t, "keyword over 1000 chars", d.SetRelaySettings(longKW))

	badXC := base
	badXC.XClientTrustedCIDRs = []string{"not-cidr"}
	wantErr(t, "invalid xclient cidr", d.SetRelaySettings(badXC))

	badGP := base
	badGP.GreetPauseMS = 20000
	wantErr(t, "greet pause over cap", d.SetRelaySettings(badGP))

	badGPExempt := base
	badGPExempt.GreetPauseExemptCIDRs = []string{"999.0.0.0/8"}
	wantErr(t, "invalid greet pause exempt cidr", d.SetRelaySettings(badGPExempt))
}

func TestLookupAddressValidSinceAndAliasPreservation(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	dir := t.TempDir()
	seedDomain(t, d, dir, "rrvs.test")
	_, err := d.CreateUser("alice@rrvs.test", "StrongPass!123", dir)
	mustNoErr(t, "create user", err)

	vsUser, isAlias, found, err := d.LookupAddressValidSince("alice@rrvs.test")
	mustNoErr(t, "lookup user valid_since", err)
	wantEq(t, "user found", found, true)
	wantEq(t, "user not alias", isAlias, false)
	if vsUser <= 0 {
		t.Fatalf("expected positive valid_since for created user, got %d", vsUser)
	}

	okAlias, err := d.SetAliasesFor("alice@rrvs.test", []string{"a1@rrvs.test"})
	mustNoErr(t, "set initial alias", err)
	wantEq(t, "initial alias user found", okAlias, true)
	oldTS := time.Now().Add(-72 * time.Hour).Unix()
	if _, err := db.Exec(`UPDATE aliases SET valid_since = ? WHERE aliasname = 'a1@rrvs.test'`, oldTS); err != nil {
		t.Fatal(err)
	}
	okAlias2, err := d.SetAliasesFor("alice@rrvs.test", []string{"a1@rrvs.test", "a2@rrvs.test"})
	mustNoErr(t, "add second alias", err)
	wantEq(t, "second alias user found", okAlias2, true)

	vsA1, a1Alias, a1Found, err := d.LookupAddressValidSince("a1@rrvs.test")
	mustNoErr(t, "lookup kept alias", err)
	wantEq(t, "a1 found", a1Found, true)
	wantEq(t, "a1 isAlias", a1Alias, true)
	wantEq(t, "kept alias preserved valid_since", vsA1, oldTS)

	vsA2, _, a2Found, err := d.LookupAddressValidSince("a2@rrvs.test")
	mustNoErr(t, "lookup new alias", err)
	wantEq(t, "a2 found", a2Found, true)
	if vsA2 <= oldTS {
		t.Fatalf("new alias valid_since=%d should be newer than %d", vsA2, oldTS)
	}
}
