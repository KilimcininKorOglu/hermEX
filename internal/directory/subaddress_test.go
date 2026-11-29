package directory

import (
	"path/filepath"
	"testing"
)

func TestStaticAccountsSubaddress(t *testing.T) {
	alicePath := filepath.Join(t.TempDir(), "alice")
	bobPath := filepath.Join(t.TempDir(), "bob")
	bobSpecialPath := filepath.Join(t.TempDir(), "bob-special")

	accounts := StaticAccounts{
		"alice@hermex.test":       {MailboxPath: alicePath},
		"bob@hermex.test":         {MailboxPath: bobPath},
		"bob+special@hermex.test": {MailboxPath: bobSpecialPath},
	}

	tests := []struct {
		address  string
		wantPath string
		wantOK   bool
	}{
		{"alice@hermex.test", alicePath, true},
		{"alice+newsletter@hermex.test", alicePath, true},
		{"alice+tag1+tag2@hermex.test", alicePath, true},
		{"alice+@hermex.test", alicePath, true},
		{"bob@hermex.test", bobPath, true},
		// Exact match priority:
		{"bob+special@hermex.test", bobSpecialPath, true},
		{"bob+other@hermex.test", bobPath, true},
		{"charlie@hermex.test", "", false},
		{"charlie+tag@hermex.test", "", false},
	}

	for _, tt := range tests {
		gotPath, gotOK := accounts.Resolve(tt.address)
		if gotOK != tt.wantOK || gotPath != tt.wantPath {
			t.Errorf("Resolve(%q) = (%q, %v), want (%q, %v)",
				tt.address, gotPath, gotOK, tt.wantPath, tt.wantOK)
		}
	}
}

func TestSQLDirectorySubaddress(t *testing.T) {
	d, rawDB := freshDirectory(t)
	if rawDB == nil {
		t.Fatal("expected non-nil rawDB")
	}
	root := t.TempDir()
	seedDomain(t, d, root, "hermex.test")
	aliceMaildir := filepath.Join(root, "users", "hermex.test", "alice")
	aliceID, err := d.CreateUser("alice@hermex.test", "secret-pw1", aliceMaildir)
	mustNoErr(t, "create user alice", err)
	if aliceID <= 0 {
		t.Fatalf("expected positive aliceID, got %d", aliceID)
	}
	mustNoErr(t, "create alias postmaster", d.CreateAlias("postmaster@hermex.test", "alice@hermex.test"))

	specialMaildir := filepath.Join(root, "users", "hermex.test", "special")
	specialID, err := d.CreateUser("alice+special@hermex.test", "secret-pw2", specialMaildir)
	mustNoErr(t, "create user alice+special", err)
	if specialID <= 0 {
		t.Fatalf("expected positive specialID, got %d", specialID)
	}

	// 1. Subaddress of base user resolves to aliceMaildir.
	path, ok := d.Resolve("alice+shopping@hermex.test")
	wantEq(t, "Resolve alice+shopping ok", ok, true)
	wantEq(t, "Resolve alice+shopping maildir", path, aliceMaildir)

	// 2. Subaddress of alias resolves to aliceMaildir.
	path, ok = d.Resolve("postmaster+support@hermex.test")
	wantEq(t, "Resolve postmaster+support ok", ok, true)
	wantEq(t, "Resolve postmaster+support maildir", path, aliceMaildir)

	// 3. Exact match priority: alice+special exists explicitly, so it resolves to specialMaildir.
	path, ok = d.Resolve("alice+special@hermex.test")
	wantEq(t, "Resolve alice+special ok", ok, true)
	wantEq(t, "Resolve alice+special maildir", path, specialMaildir)

	// 4. Authenticate refuses subaddress (security requirement).
	authPath, authOK := d.Authenticate("alice+shopping@hermex.test", "secret-pw1")
	wantEq(t, "Authenticate alice+shopping ok", authOK, false)
	wantEq(t, "Authenticate alice+shopping maildir empty", authPath, "")

	// 5. Authenticate works for exact canonical account.
	authPath, authOK = d.Authenticate("alice@hermex.test", "secret-pw1")
	wantEq(t, "Authenticate alice ok", authOK, true)
	wantEq(t, "Authenticate alice maildir", authPath, aliceMaildir)

	// 6. Forwarding resolution follows subaddress fallback.
	existed, err := d.SetForward("alice@hermex.test", ForwardRedirect, "boss@external.test")
	mustNoErr(t, "set forward for alice", err)
	wantEq(t, "SetForward found alice", existed, true)

	fi, has, err := d.GetForward("alice+shopping@hermex.test")
	mustNoErr(t, "GetForward alice+shopping", err)
	wantEq(t, "GetForward alice+shopping has", has, true)
	wantEq(t, "GetForward alice+shopping destination", fi.Destination, "boss@external.test")
	wantEq(t, "GetForward alice+shopping type", fi.Type, ForwardRedirect)

	fi, has, err = d.GetForward("postmaster+support@hermex.test")
	mustNoErr(t, "GetForward postmaster+support", err)
	wantEq(t, "GetForward postmaster+support has", has, true)
	wantEq(t, "GetForward postmaster+support destination", fi.Destination, "boss@external.test")

	// 7. Identities returns primary user identities when queried with subaddress.
	ids, err := d.Identities("alice+shopping@hermex.test")
	mustNoErr(t, "Identities alice+shopping", err)
	if len(ids) == 0 {
		t.Fatalf("Identities alice+shopping returned empty, want identities")
	}
	wantEq(t, "Identities alice+shopping primary login", ids[0], "alice@hermex.test")
}
