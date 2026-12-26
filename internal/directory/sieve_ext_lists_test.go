package directory

import (
	"reflect"
	"testing"
)

func assertSieveENotifySettingsRoundTrip(t *testing.T, d *SQLDirectory) {
	t.Helper()
	want := SieveSettings{
		RuleMode:                    SieveRuleModeSieveFirst,
		MaxScriptBytes:              65536,
		MaxScripts:                  10,
		MaxActions:                  20,
		MaxRedirects:                4,
		MinVacationSeconds:          60,
		MaxVacationSeconds:          86400,
		ENotifyMaxPerMessage:        7,
		ENotifyWebhookEnabled:       true,
		ENotifyWebhookAllowInternal: false,
	}
	mustNoErr(t, "set sieve settings", d.SetSieveSettings(want))
	got, hasRow, err := d.GetSieveSettings()
	mustNoErr(t, "get sieve settings", err)
	if !hasRow || !reflect.DeepEqual(got, want) {
		t.Fatalf("settings round-trip = (%+v, %t), want %+v", got, hasRow, want)
	}
	bad := want
	bad.ENotifyMaxPerMessage = 99
	if err := d.SetSieveSettings(bad); err == nil {
		t.Fatal("expected error for enotify_max_per_message=99")
	}
	afterBad, hasAfter, err := d.GetSieveSettings()
	mustNoErr(t, "re-read settings after refusal", err)
	if !hasAfter || !reflect.DeepEqual(afterBad, want) {
		t.Fatalf("refusal changed sieve_settings: %+v", afterBad)
	}
}

func assertSieveExtListValidationAndScope(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	if _, err := d.UpsertSieveExtList(0, "bad/name", "x", true); err == nil {
		t.Fatal("expected error for invalid extlist name")
	}
	if _, err := d.UpsertSieveExtList(99999, "valid", "x", true); err == nil {
		t.Fatal("expected error for missing domain id")
	}
	sysList, err := d.UpsertSieveExtList(0, "VIP", "system vip", true)
	mustNoErr(t, "upsert sys list", err)
	count, err := d.SetSieveExtListMembers(0, "vip", []string{"One@Example.COM", "one@example.com", "two@example.com"})
	mustNoErr(t, "set sys members", err)
	wantEq(t, "deduped member count", count, 2)
	if sysList.ID == 0 || domA == 0 || domB == 0 {
		t.Fatalf("expected non-zero IDs: sys=%d domA=%d domB=%d", sysList.ID, domA, domB)
	}
}

func TestSieveExtListsCRUDScopeAndSettings(t *testing.T) {
	db := openTestDB(t)
	d := NewSQL(db)
	mustNoErr(t, "ensure schema", d.EnsureSchema())
	cleanTables(t, db)
	root := t.TempDir()
	domA := mustCreateDomain(t, d, root, "ext-a.test")
	domB := mustCreateDomain(t, d, root, "ext-b.test")

	assertSieveExtListValidationAndScope(t, d, domA, domB)

	_, err := d.UpsertSieveExtList(domA, "vip", "domain override", true)
	mustNoErr(t, "upsert domA list", err)
	_, err = d.SetSieveExtListMembers(domA, "vip", []string{"boss@ext-a.test"})
	mustNoErr(t, "set domA members", err)

	resA, okA, err := d.ResolveSieveExtList("ext-a.test", "VIP")
	mustNoErr(t, "resolve domA", err)
	if !okA || !reflect.DeepEqual(resA.Members, []string{"boss@ext-a.test"}) {
		t.Fatalf("resolve domA = (%+v, %t)", resA, okA)
	}
	resB, okB, err := d.ResolveSieveExtList("ext-b.test", "vip")
	mustNoErr(t, "resolve domB fallback", err)
	if !okB || !reflect.DeepEqual(resB.Members, []string{"one@example.com", "two@example.com"}) {
		t.Fatalf("resolve domB = (%+v, %t)", resB, okB)
	}

	if _, err := d.SetSieveExtListMembers(0, "vip", []string{"bad\r\nvalue"}); err == nil {
		t.Fatal("expected error for CRLF member")
	}
	kept, found, err := d.GetSieveExtList(0, "vip")
	mustNoErr(t, "re-read sys list after refusal", err)
	if !found || len(kept.Members) != 2 {
		t.Fatalf("refusal mutated members: %+v", kept)
	}

	del, err := d.DeleteSieveExtList(domA, "vip")
	mustNoErr(t, "delete domA list", err)
	wantEq(t, "deleted domA", del, true)
	assertSieveENotifySettingsRoundTrip(t, d)
}
