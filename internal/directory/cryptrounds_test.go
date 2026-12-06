package directory

import (
	"strings"
	"testing"

	"hermex/internal/crypt"
	"hermex/internal/logging"
)

// TestNewHashesCarryTheCurrentWorkFactor is the defect itself. The scheme's own
// default is 5000 rounds, which a commodity GPU strips off a leaked database in
// minutes, and the hash generator took that default by passing no salt at all.
func TestNewHashesCarryTheCurrentWorkFactor(t *testing.T) {
	h, err := sqlCryptNewHash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$6$rounds=") {
		t.Fatalf("hash %q carries no rounds parameter, so it was made at the scheme default", h)
	}
	rounds, ok := crypt.Rounds(h)
	if !ok || rounds != activeCryptRounds {
		t.Errorf("hash was made at %d rounds (ok=%v), want %d", rounds, ok, activeCryptRounds)
	}
	if cryptRounds != 600000 {
		t.Errorf("production cryptRounds = %d, want 600000", cryptRounds)
	}
	if !sqlCryptVerify("correct horse battery staple", h) {
		t.Error("the hash does not verify its own password")
	}
	if sqlCryptVerify("wrong password", h) {
		t.Error("the hash verifies a wrong password")
	}
}

// TestDecoyMatchesTheCurrentWorkFactor guards the timing oracle the decoy exists to
// close. A login naming no usable account is verified against the decoy so failure
// costs what a wrong password costs. Raising the real factor without raising the
// decoy makes the decoy a fraction of the cost, and the difference enumerates which
// addresses exist.
func TestDecoyMatchesTheCurrentWorkFactor(t *testing.T) {
	rounds, ok := crypt.Rounds(decoyPasswordHash)
	if !ok {
		t.Fatalf("the production decoy is not a sha512-crypt hash: %q", decoyPasswordHash)
	}
	if rounds != cryptRounds {
		t.Errorf("the production decoy costs %d rounds against a real hash's %d, so a failed lookup is measurably cheaper than a wrong password", rounds, cryptRounds)
	}
	activeRounds, activeOK := crypt.Rounds(activeDecoyHash)
	if !activeOK || activeRounds != activeCryptRounds {
		t.Errorf("the active decoy costs %d rounds (ok=%v) against activeCryptRounds %d", activeRounds, activeOK, activeCryptRounds)
	}
}

// TestCryptRoundsReadsStoredHashes pins the parser the upgrade decision rests on.
func TestCryptRoundsReadsStoredHashes(t *testing.T) {
	for _, tc := range []struct {
		name, stored string
		want         int
		wantOK       bool
	}{
		{"explicit rounds", "$6$rounds=600000$salt$hash", 600000, true},
		{"no rounds parameter", "$6$salt$hash", crypt.SHA512RoundsDefault, true},
		{"md5-crypt", "$1$salt$hash", 0, false},
		{"empty", "", 0, false},
		{"unparseable rounds", "$6$rounds=abc$salt$hash", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := crypt.Rounds(tc.stored)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("crypt.Rounds(%q) = (%d, %v), want (%d, %v)", tc.stored, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestNeedsRehashCoversEveryWeakerHash proves nothing weaker than the current
// factor is treated as good enough, including the md5-crypt hashes the verifier
// still accepts for interoperability.
func TestNeedsRehashCoversEveryWeakerHash(t *testing.T) {
	for _, stored := range []string{
		"$6$salt$hash",               // the 5000-round default
		"$6$rounds=5000$salt$hash",   // the same, stated
		"$6$rounds=210000$salt$hash", // raised, but not to production cryptRounds
		"$1$salt$hash",               // md5-crypt
		"",                           // no hash at all
	} {
		if !needsRehashAt(stored, cryptRounds) {
			t.Errorf("%q is treated as strong enough for production cryptRounds", stored)
		}
	}
	if !needsRehash("$6$salt$hash") {
		t.Errorf("5000-round default must always need rehash under activeCryptRounds (%d)", activeCryptRounds)
	}
	for _, stored := range []string{
		"$6$rounds=600000$salt$hash",
		"$6$rounds=1000000$salt$hash", // an operator who went further keeps it
	} {
		if needsRehashAt(stored, cryptRounds) || needsRehash(stored) {
			t.Errorf("%q would be needlessly re-hashed", stored)
		}
	}
}

// TestLoginUpgradesAnOldHash is the half that reaches the people who are already
// users. The factor is baked into each hash, so raising it alone changes nothing
// for an existing account until its password is set again, which for most accounts
// is never.
func TestLoginUpgradesAnOldHash(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	const user, pass = "alice@acme.test", "correct horse battery staple"
	seedUser(t, d, root, user, pass)

	// Put the account back on a hash made at the old default, the state every
	// account created before this change is in.
	weak, err := crypt.NewSHA512(pass, crypt.SHA512RoundsDefault)
	mustNoErr(t, "build the old-style hash", err)
	if !strings.HasPrefix(weak, "$6$") || strings.Contains(weak, "rounds=") {
		t.Fatalf("the fixture is not an old-style hash: %q", weak)
	}
	execRows(t, "store the old-style hash", 1)(db.Exec(`UPDATE users SET password = ? WHERE username = ?`, weak, user))

	path, ok := d.Authenticate(user, pass)
	wantEq(t, "the old hash authenticates (raising the factor must not break logins)", ok, true)
	if path == "" {
		t.Error("Authenticate succeeded with empty maildir path")
	}

	var stored string
	mustNoErr(t, "read the stored hash",
		db.QueryRow(`SELECT password FROM users WHERE username = ?`, user).Scan(&stored))
	wantEq(t, "the stored hash needs a re-hash after a login", needsRehash(stored), false)

	// The upgrade must not have changed what the password is.
	path, ok = d.Authenticate(user, pass)
	wantEq(t, "the re-hashed account accepts its own password", ok, true)
	if path == "" {
		t.Error("re-hashed Authenticate succeeded with empty maildir path")
	}
	wrongPath, wrong := d.Authenticate(user, "wrong password")
	wantEq(t, "the re-hashed account accepts a wrong password", wrong, false)
	wantEq(t, "wrong password path", wrongPath, "")
}

// TestWrongPasswordDoesNotUpgrade proves the re-hash is gated on a successful
// verify. Re-storing on a failed login would be a write an unauthenticated caller
// can trigger at will, and would need a plaintext nobody proved.
func TestWrongPasswordDoesNotUpgrade(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	const user, pass = "bob@acme.test", "correct horse battery staple"
	seedUser(t, d, root, user, pass)
	weak, err := crypt.NewSHA512(pass, crypt.SHA512RoundsDefault)
	if err != nil {
		t.Fatal(err)
	}
	execRows(t, "store the old-style hash", 1)(db.Exec(`UPDATE users SET password = ? WHERE username = ?`, weak, user))

	if path, ok := d.Authenticate(user, "not the password"); ok || path != "" {
		t.Fatalf("a wrong password authenticated (%q, %v)", path, ok)
	}
	var stored string
	if err := db.QueryRow(`SELECT password FROM users WHERE username = ?`, user).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != weak {
		t.Error("a failed login rewrote the stored hash")
	}
}

// TestRehashFailureIsLogged proves a re-hash the store refuses still admits the
// correct password, keeps the old hash, and records the failure in the central
// log, so an account stuck below the target rounds is visible to the operator.
func TestRehashFailureIsLogged(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	const user, pass = "dave@acme.test", "correct horse battery staple"
	seedUser(t, d, root, user, pass)
	weak, err := crypt.NewSHA512(pass, crypt.SHA512RoundsDefault)
	mustNoErr(t, "hash with the default rounds", err)
	execRows(t, "store the old-style hash", 1)(db.Exec(`UPDATE users SET password = ? WHERE username = ?`, weak, user))
	sink := &captureSink{}
	d.SetLogger(logging.New(sink))
	installFailTrigger(t, db, "test_rehash_fail", "UPDATE", "users")

	path, ok := d.Authenticate(user, pass)
	wantEq(t, "the correct password signs in", ok, true)
	if path == "" {
		t.Error("the sign-in returned an empty maildir")
	}
	var stored string
	mustNoErr(t, "read the stored hash", db.QueryRow(`SELECT password FROM users WHERE username = ?`, user).Scan(&stored))
	wantEq(t, "the refused re-hash kept the old hash", stored, weak)
	e := wantWarnEvent(t, sink, "directory.rehash.fail")
	wantEq(t, "the failed account", e.Fields["user"], any(user))
}

// TestUpgradeIsOncePerAccount proves a logged-in account is not re-hashed on every
// request. The re-hash costs a full hash generation, which on the login path would
// otherwise be paid forever rather than once.
func TestUpgradeIsOncePerAccount(t *testing.T) {
	d, db := freshDirectory(t)
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	const user, pass = "carol@acme.test", "correct horse battery staple"
	seedUser(t, d, root, user, pass)
	if path, ok := d.Authenticate(user, pass); !ok || path == "" {
		t.Fatalf("login failed (%q, %v)", path, ok)
	}
	var first string
	if err := db.QueryRow(`SELECT password FROM users WHERE username = ?`, user).Scan(&first); err != nil {
		t.Fatal(err)
	}

	// upgradeHash generates a hash only after needsRehash reports the stored one
	// stale, so a current hash is what keeps the repeat login from paying for it.
	if needsRehash(first) {
		t.Fatal("the hash stored by the first login still reads as needing a re-hash")
	}

	if path, ok := d.Authenticate(user, pass); !ok || path == "" {
		t.Fatalf("second login failed (%q, %v)", path, ok)
	}
	var second string
	if err := db.QueryRow(`SELECT password FROM users WHERE username = ?`, user).Scan(&second); err != nil {
		t.Fatal(err)
	}
	// Every re-hash carries a fresh salt, so an unchanged hash proves none ran.
	if second != first {
		t.Error("an already-current hash was rewritten, so every login pays for a re-hash")
	}
}
