package directory

import "testing"

func TestResolveDisplayNames(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	aliceID, err := d.CreateUser("alice@hermex.test", "secret-pw1", root+"/alice")
	mustNoErr(t, "create alice", err)
	if _, err := d.CreateUser("bob@hermex.test", "secret-pw1", root+"/bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO user_properties (user_id, proptag, order_id, propval_str) VALUES (?, ?, 1, ?)`,
		aliceID, prDisplayName, "Alice Kaya"); err != nil {
		t.Fatal(err)
	}

	got, err := d.ResolveDisplayNames([]string{"ALICE@hermex.test", "bob@hermex.test", "missing@hermex.test", ""})
	mustNoErr(t, "ResolveDisplayNames", err)
	if got["alice@hermex.test"] != "Alice Kaya" {
		t.Fatalf("alice display name = %q, want Alice Kaya", got["alice@hermex.test"])
	}
	if got["bob@hermex.test"] != "bob@hermex.test" {
		t.Fatalf("bob fallback display name = %q, want bob@hermex.test", got["bob@hermex.test"])
	}
	if _, exists := got["missing@hermex.test"]; exists {
		t.Fatalf("missing user should not appear in result: %+v", got)
	}

	static := StaticAccounts{
		"alice@hermex.test": {DisplayName: "Static Alice"},
		"bob@hermex.test":   {},
	}
	sGot, err := static.ResolveDisplayNames([]string{"ALICE@hermex.test", "bob@hermex.test"})
	mustNoErr(t, "static ResolveDisplayNames", err)
	if sGot["alice@hermex.test"] != "Static Alice" || sGot["bob@hermex.test"] != "bob@hermex.test" {
		t.Fatalf("static display names = %+v", sGot)
	}
}
