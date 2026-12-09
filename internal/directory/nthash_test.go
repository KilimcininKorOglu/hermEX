package directory

import (
	"slices"
	"testing"

	"hermex/internal/ntlm"
)

func seedNTHashEnv(t *testing.T) *SQLDirectory {
	t.Helper()
	d := freshSQL(t)
	d.SetKeySecret([]byte("0123456789abcdef0123456789abcdef"))
	root := t.TempDir()
	seedDomain(t, d, root, "acme.test")
	seedUser(t, d, root, "u@acme.test", "SecretPass!1")
	return d
}

func assertNTHashPresence(t *testing.T, d NTHashProvider, user, secret string, want bool) {
	t.Helper()
	hashes, err := d.NTHashes(user)
	if err != nil {
		t.Fatalf("NTHashes(%q): %v", user, err)
	}
	got := slices.Contains(hashes, ntlm.NTHash(secret))
	if got != want {
		t.Fatalf("NTHashes(%q) contains %q hash = %v, want %v (len=%d)", user, secret, got, want, len(hashes))
	}
}

func TestNTHashesWrappedAndSetPassword(t *testing.T) {
	d := seedNTHashEnv(t)
	var raw string
	if err := d.db.QueryRow(`SELECT nt_hash FROM users WHERE username = 'u@acme.test'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) < len(wrapPrefix) || raw[:len(wrapPrefix)] != wrapPrefix {
		t.Fatalf("stored nt_hash = %q, want enc:v1: wrapped value", raw)
	}
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", true)

	ok, err := d.SetPassword("u@acme.test", "NewSecret!2")
	if err != nil || !ok {
		t.Fatalf("SetPassword = (%v, %v)", ok, err)
	}
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", false)
	assertNTHashPresence(t, d, "u@acme.test", "NewSecret!2", true)
}

func TestNTHashesBackfillAnd2FAIsolation(t *testing.T) {
	d := seedNTHashEnv(t)
	if res, err := d.db.Exec(`UPDATE users SET nt_hash = '' WHERE username = 'u@acme.test'`); err != nil || res == nil {
		t.Fatalf("clear nt_hash: err=%v", err)
	}
	if path, ok := d.Authenticate("u@acme.test", "SecretPass!1"); !ok || path == "" {
		t.Fatalf("Authenticate failed during backfill check")
	}
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", true)

	appSecret, err := d.CreateAppPassword("u@acme.test", "Outlook")
	if err != nil {
		t.Fatal(err)
	}
	enableSecondFactor(t, d, "u@acme.test")
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", false)
	assertNTHashPresence(t, d, "u@acme.test", appSecret, true)
	assertNTHashPresence(t, StaticAccounts{"a@b": {Password: "SecretPass!1"}}, "a@b", "SecretPass!1", true)
}

func TestNTHashesMustChangeAndKeyMismatch(t *testing.T) {
	d := seedNTHashEnv(t)
	if res, err := d.db.Exec(`UPDATE users SET must_change_password = 1 WHERE username = 'u@acme.test'`); err != nil || res == nil {
		t.Fatalf("set must_change_password: %v", err)
	}
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", false)

	if res, err := d.db.Exec(`UPDATE users SET must_change_password = 0 WHERE username = 'u@acme.test'`); err != nil || res == nil {
		t.Fatalf("clear must_change_password: %v", err)
	}
	d.SetKeySecret([]byte("wrong-secret-0123456789abcdef01"))
	assertNTHashPresence(t, d, "u@acme.test", "SecretPass!1", false)
}
