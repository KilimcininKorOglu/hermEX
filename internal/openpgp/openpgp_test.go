package openpgp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func mustGenKeyPair(t *testing.T, email, algo, pass string) (pub, priv, rev string, info KeyInfo) {
	t.Helper()
	var err error
	pub, priv, rev, info, err = GenerateKey("Test User", email, algo, pass, 365)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", algo, err)
	}
	return pub, priv, rev, info
}

func mustLoadEntities(t *testing.T, pub, priv, pass string) (pubEnt, secEnt *openpgp.Entity) {
	t.Helper()
	var err error
	pubEnt, _, err = ParsePublicKey(pub)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	secEnt, _, err = ParsePrivateKey(priv, pass)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	return pubEnt, secEnt
}

func TestWKDHashVectorAndValidation(t *testing.T) {
	// Test vector from draft-koch-openpgp-webkey-service §3.1:
	// Joe.Doe@Example.ORG -> local-part "joe.doe" -> iy9q119eutrkn8s1mk4r39qejnbu3n5q
	got := WKDHash("Joe.Doe")
	want := "iy9q119eutrkn8s1mk4r39qejnbu3n5q"
	if got != want {
		t.Fatalf("WKDHash(Joe.Doe) = %q, want %q", got, want)
	}
	if !ValidWKDHash(want) {
		t.Fatalf("ValidWKDHash(%q) = false, want true", want)
	}
	for _, bad := range []string{"", "too-short", strings.Repeat("a", 33), "00000000000000000000000000000000"} {
		if ValidWKDHash(bad) {
			t.Errorf("ValidWKDHash(%q) = true, want false", bad)
		}
	}
}

func assertKeyMetadata(t *testing.T, pub, priv, rev string, info KeyInfo, pass string) {
	t.Helper()
	if info.Fingerprint == "" || len(info.Emails) != 1 || info.Emails[0] != "alice@hermex.test" || info.Revoked {
		t.Fatalf("unexpected KeyInfo: %+v", info)
	}
	pubEnt, secEnt := mustLoadEntities(t, pub, priv, pass)
	if len(pubEnt.Subkeys) == 0 || secEnt.PrimaryKey.KeyId != pubEnt.PrimaryKey.KeyId {
		t.Fatalf("parsed entity mismatch")
	}
	assertRevocationAndBinary(t, pubEnt, rev)
}

func assertRevocationAndBinary(t *testing.T, pubEnt *openpgp.Entity, rev string) {
	t.Helper()
	revEnt, revInfo, err := ParsePublicKey(rev)
	if err != nil || revEnt == nil || !revInfo.Revoked {
		t.Fatalf("revocation certificate not parsed as revoked: err=%v revoked=%v", err, revInfo.Revoked)
	}
	bin, err := ExportPublicBinary(pubEnt)
	if err != nil || len(bin) == 0 {
		t.Fatalf("ExportPublicBinary failed: %v", err)
	}
}

func TestGenerateAndParseCurve25519AndRSA(t *testing.T) {
	for _, algo := range []string{AlgoCurve25519, AlgoRSA4096} {
		t.Run(algo, func(t *testing.T) {
			pub, priv, rev, info := mustGenKeyPair(t, "alice@hermex.test", algo, "StrongPass!23")
			assertKeyMetadata(t, pub, priv, rev, info, "StrongPass!23")
			if _, _, err := ParsePrivateKey(priv, "wrong-pass"); err == nil {
				t.Fatalf("ParsePrivateKey accepted wrong passphrase")
			}
			if _, _, err := ParsePublicKey(priv); err == nil {
				t.Fatalf("ParsePublicKey accepted a private key block")
			}
		})
	}
}

func TestPGPMIMESignVerifyRoundTrip(t *testing.T) {
	alicePub, alicePriv, _, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	alicePubEnt, aliceSec := mustLoadEntities(t, alicePub, alicePriv, "alice-pass")
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nConfidential OpenPGP body.\r\n")

	signed, err := Sign(inner, aliceSec)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !IsSigned(signed) || IsEncrypted(signed) {
		t.Fatalf("unexpected detection flags for signed message")
	}
	vr, err := Verify(signed, openpgp.EntityList{alicePubEnt})
	if err != nil || !vr.Verified {
		t.Fatalf("Verify valid signed message failed: vr=%+v err=%v", vr, err)
	}
	tampered := bytes.Replace(signed, []byte("Confidential"), []byte("Manipulated."), 1)
	if bad, badErr := Verify(tampered, openpgp.EntityList{alicePubEnt}); badErr == nil || bad.Verified {
		t.Fatalf("Verify accepted tampered content: bad=%+v err=%v", bad, badErr)
	}
}

func TestPGPMIMEEncryptDecryptRoundTrip(t *testing.T) {
	alicePub, alicePriv, _, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	bobPub, bobPriv, _, _ := mustGenKeyPair(t, "bob@hermex.test", AlgoCurve25519, "bob-pass")
	_, charliePriv, _, _ := mustGenKeyPair(t, "charlie@hermex.test", AlgoCurve25519, "cpass")
	alicePubEnt, aliceSec := mustLoadEntities(t, alicePub, alicePriv, "alice-pass")
	bobPubEnt, bobSec := mustLoadEntities(t, bobPub, bobPriv, "bob-pass")
	charlieSec, _, err := ParsePrivateKey(charliePriv, "cpass")
	if err != nil {
		t.Fatal(err)
	}

	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nSecret roundtrip\r\n")
	enc, err := SignAndEncrypt(inner, aliceSec, []*openpgp.Entity{bobPubEnt, alicePubEnt})
	if err != nil {
		t.Fatalf("SignAndEncrypt: %v", err)
	}
	if !IsEncrypted(enc) || IsSigned(enc) {
		t.Fatalf("unexpected detection flags for encrypted message")
	}
	dr, err := Decrypt(enc, bobSec, openpgp.EntityList{alicePubEnt})
	if err != nil || !dr.Signed || !dr.Verified {
		t.Fatalf("Decrypt(SignAndEncrypt) failed: dr=%+v err=%v", dr, err)
	}
	if _, err := Decrypt(enc, charlieSec, nil); err == nil {
		t.Fatalf("Decrypt succeeded with non-recipient key")
	}
}

func buildArmorCipherMsg(t *testing.T, to *openpgp.Entity, signer *openpgp.Entity, body []byte) string {
	t.Helper()
	var armBuf bytes.Buffer
	arm, err := armor.Encode(&armBuf, openpgp.MessageType, nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := openpgp.Encrypt(arm, []*openpgp.Entity{to}, signer, nil, cryptoConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pt.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := pt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := arm.Close(); err != nil {
		t.Fatal(err)
	}
	return armBuf.String()
}

func TestCombinedSection62DecryptAndVerify(t *testing.T) {
	alicePub, alicePriv, _, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	bobPub, bobPriv, _, _ := mustGenKeyPair(t, "bob@hermex.test", AlgoCurve25519, "bob-pass")
	alicePubEnt, aliceSec := mustLoadEntities(t, alicePub, alicePriv, "alice-pass")
	bobPubEnt, bobSec := mustLoadEntities(t, bobPub, bobPriv, "bob-pass")

	arm := buildArmorCipherMsg(t, bobPubEnt, aliceSec, []byte("Content-Type: text/plain\r\n\r\nCombined inner\r\n"))
	combinedMIME := "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"c\"\r\n\r\n" +
		"--c\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n" +
		"--c\r\nContent-Type: application/octet-stream\r\n\r\n" + arm + "\r\n--c--\r\n"
	dr, err := Decrypt([]byte(combinedMIME), bobSec, openpgp.EntityList{alicePubEnt})
	if err != nil || !dr.Signed || !dr.Verified || !bytes.Contains(dr.Plaintext, []byte("Combined inner")) {
		t.Fatalf("combined RFC 3156 §6.2 decrypt failed: dr=%+v err=%v", dr, err)
	}
}

func TestInlineClearsignedSupport(t *testing.T) {
	alicePub, alicePriv, _, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	alicePubEnt, aliceSec := mustLoadEntities(t, alicePub, alicePriv, "alice-pass")

	var csBuf bytes.Buffer
	cw, err := clearsign.Encode(&csBuf, aliceSec.PrivateKey, cryptoConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cw.Write([]byte("Inline signed text line.\n")); err != nil {
		t.Fatal(err)
	}
	if err := cw.Close(); err != nil {
		t.Fatal(err)
	}
	inlineMsg := []byte("From: alice@hermex.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + csBuf.String())
	if !IsInlineSigned(inlineMsg) {
		t.Fatalf("IsInlineSigned = false")
	}
	vr, err := Verify(inlineMsg, openpgp.EntityList{alicePubEnt})
	if err != nil || !vr.Verified || !vr.Inline || !bytes.Contains(vr.Content, []byte("Inline signed text line.")) {
		t.Fatalf("Verify(inline) failed: vr=%+v err=%v", vr, err)
	}
}

func TestValidateRevocationArmor(t *testing.T) {
	pub, priv, rev, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	if err := ValidateRevocationArmor(rev); err != nil {
		t.Fatalf("ValidateRevocationArmor(full rev): %v", err)
	}
	standalone := extractStandaloneRevocation(t, rev)
	if err := ValidateRevocationArmor(standalone); err != nil {
		t.Fatalf("ValidateRevocationArmor(standalone rev): %v", err)
	}
	for _, bad := range []string{"", "not pgp", pub, priv} {
		if err := ValidateRevocationArmor(bad); err == nil {
			t.Errorf("ValidateRevocationArmor accepted non-revocation input (%d bytes)", len(bad))
		}
	}
}

func extractStandaloneRevocation(t *testing.T, fullRev string) string {
	t.Helper()
	blk, err := armor.Decode(strings.NewReader(fullRev))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}
	pr := packet.NewReader(blk.Body)
	var out bytes.Buffer
	aw, err := armor.Encode(&out, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatalf("armor.Encode: %v", err)
	}
	for pkt, rErr := pr.Next(); rErr == nil; pkt, rErr = pr.Next() {
		sig, ok := pkt.(*packet.Signature)
		if ok && sig.SigType == packet.SigTypeKeyRevocation {
			if sErr := sig.Serialize(aw); sErr != nil {
				t.Fatalf("sig.Serialize: %v", sErr)
			}
		}
	}
	if cErr := aw.Close(); cErr != nil {
		t.Fatalf("aw.Close: %v", cErr)
	}
	return out.String()
}

func TestInlineEncryptedSupport(t *testing.T) {
	alicePub, alicePriv, _, _ := mustGenKeyPair(t, "alice@hermex.test", AlgoCurve25519, "alice-pass")
	bobPub, bobPriv, _, _ := mustGenKeyPair(t, "bob@hermex.test", AlgoCurve25519, "bob-pass")
	alicePubEnt, aliceSec := mustLoadEntities(t, alicePub, alicePriv, "alice-pass")
	bobPubEnt, bobSec := mustLoadEntities(t, bobPub, bobPriv, "bob-pass")

	arm := buildArmorCipherMsg(t, bobPubEnt, aliceSec, []byte("Secret inline note"))
	inlineCipher := []byte("From: alice@hermex.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + arm)
	if !IsInlineEncrypted(inlineCipher) {
		t.Fatalf("IsInlineEncrypted = false")
	}
	idr, err := Decrypt(inlineCipher, bobSec, openpgp.EntityList{alicePubEnt})
	if err != nil || !idr.Inline || !idr.Signed || !idr.Verified || string(idr.Plaintext) != "Secret inline note" {
		t.Fatalf("Decrypt(inline) failed: dr=%+v err=%v", idr, err)
	}
}
