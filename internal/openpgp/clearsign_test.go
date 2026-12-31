package openpgp

import (
	"bytes"
	"strings"
	"testing"

	pgpcrypto "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

func TestClearsignRoundTripAndRefusals(t *testing.T) {
	pub, priv, _, info := mustGenKeyPair(t, "sec@hermex.test", AlgoCurve25519, "pass-123")
	if info.Fingerprint == "" {
		t.Fatal("missing fingerprint")
	}
	pubEnt, secEnt := mustLoadEntities(t, pub, priv, "pass-123")

	body := []byte("Canonical: https://mail.hermex.test/.well-known/security.txt\nContact: mailto:sec@hermex.test\n")
	signed, err := Clearsign(body, secEnt)
	if err != nil {
		t.Fatalf("Clearsign: %v", err)
	}
	if !bytes.Contains(signed, []byte("-----BEGIN PGP SIGNED MESSAGE-----\r\n")) {
		t.Fatalf("expected CRLF PGP cleartext header, got %q", string(signed))
	}
	res, err := Verify(signed, pgpcrypto.EntityList{pubEnt})
	if err != nil || !res.Verified || !res.Inline {
		t.Fatalf("Verify failed: res=%+v err=%v", res, err)
	}
	if !strings.Contains(string(res.Content), "Contact: mailto:sec@hermex.test") {
		t.Fatalf("unexpected verified content: %q", string(res.Content))
	}
	assertClearsignRefusals(t, body, priv)
}

func assertClearsignRefusals(t *testing.T, body []byte, priv string) {
	t.Helper()
	if _, err := Clearsign(body, nil); err == nil {
		t.Fatal("expected nil signer refusal")
	}
	blk, err := armor.Decode(strings.NewReader(priv))
	if err != nil {
		t.Fatalf("armor decode: %v", err)
	}
	ents, err := pgpcrypto.ReadKeyRing(blk.Body)
	if err != nil || len(ents) != 1 {
		t.Fatalf("ReadKeyRing: %v", err)
	}
	if _, err := Clearsign(body, ents[0]); err == nil {
		t.Fatal("expected encrypted signer refusal")
	}
}
