package objectstore

import (
	"bytes"
	"testing"
)

func TestOpenPGPIdentityRoundTrip(t *testing.T) {
	s := openSeededStore(t)

	if _, ok, err := s.GetOpenPGPIdentity(); err != nil || ok {
		t.Fatalf("fresh store: ok=%v err=%v, want no identity", ok, err)
	}
	id := OpenPGPIdentity{
		Mode:       "server",
		PublicKey:  "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake-pub\n-----END PGP PUBLIC KEY BLOCK-----",
		PrivateKey: "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nfake-priv\n-----END PGP " + "PRIVATE KEY BLOCK-----",
		Revocation: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: revocation\n-----END PGP PUBLIC KEY BLOCK-----",
	}
	mustNoErr(t, "store server OpenPGP identity", s.SetOpenPGPIdentity(id))

	got, ok, err := s.GetOpenPGPIdentity()
	mustNoErr(t, "read OpenPGP identity", err)
	if !ok {
		t.Fatal("GetOpenPGPIdentity returned ok=false")
	}
	if got.Mode != id.Mode || got.PublicKey != id.PublicKey || got.PrivateKey != id.PrivateKey || got.Revocation != id.Revocation {
		t.Errorf("identity mismatch: got %+v want %+v", got, id)
	}

	mustNoErr(t, "clear OpenPGP identity", s.ClearOpenPGPIdentity())
	_, ok, err = s.GetOpenPGPIdentity()
	mustNoErr(t, "read OpenPGP identity after clear", err)
	wantEq(t, "identity present after clear", ok, false)
}

func TestOpenPGPVaultRoundTrip(t *testing.T) {
	s := openSeededStore(t)
	vaulted := OpenPGPIdentity{
		Mode:      "browser",
		PublicKey: "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----",
		Vault:     []byte(`{"v":1,"kdf":"PBKDF2-SHA256"}`),
	}
	mustNoErr(t, "store vaulted OpenPGP identity", s.SetOpenPGPIdentity(vaulted))

	got, ok, err := s.GetOpenPGPIdentity()
	mustNoErr(t, "read vaulted OpenPGP identity", err)
	if !ok || got.Mode != "browser" || !bytes.Equal(got.Vault, vaulted.Vault) {
		t.Errorf("vaulted identity = %+v, want browser mode with vault", got)
	}
}

func TestOpenPGPKeyStoreRoundTrip(t *testing.T) {
	s := openSeededStore(t)

	mustNoErr(t, "put bob key", s.SetOpenPGPKey("  Bob@Hermex.Test ", "bob-pub-armor"))
	mustNoErr(t, "put carol key", s.SetOpenPGPKey("carol@hermex.test", "carol-pub-armor"))

	pub, ok, err := s.GetOpenPGPKey("bob@hermex.test")
	mustNoErr(t, "get bob key", err)
	if !ok || pub != "bob-pub-armor" {
		t.Fatalf("get bob key = %q ok=%v", pub, ok)
	}
	all, err := s.ListOpenPGPKeys()
	mustNoErr(t, "list keys", err)
	wantEq(t, "stored key count", len(all), 2)

	mustNoErr(t, "delete bob key", s.DeleteOpenPGPKey("BOB@hermex.test"))
	_, ok, err = s.GetOpenPGPKey("bob@hermex.test")
	mustNoErr(t, "get bob key after delete", err)
	wantEq(t, "bob key present after delete", ok, false)
	all, err = s.ListOpenPGPKeys()
	mustNoErr(t, "list keys after delete", err)
	wantEq(t, "stored key count after delete", len(all), 1)
}
