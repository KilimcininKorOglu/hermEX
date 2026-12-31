package securitytxt

import (
	"bytes"
	"strings"
	"testing"
	"time"

	pgpcrypto "github.com/ProtonMail/go-crypto/openpgp"

	pgplib "hermex/internal/openpgp"
)

func TestNormalizeAndValidateRejectsHostileInputs(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	validExp := now.Add(90 * 24 * time.Hour).UnixMilli()
	badDocs := []struct {
		name string
		doc  Document
	}{
		{"invalid sign mode", Document{SignMode: "rsa"}},
		{"missing contact when enabled", Document{Enabled: true, ExpiresAt: validExp}},
		{"http contact", Document{Enabled: true, Contacts: []string{"http://bad.test"}, ExpiresAt: validExp}},
		{"crlf contact", Document{Enabled: true, Contacts: []string{"mailto:a@b.test\r\nPolicy: https://evil.test"}, ExpiresAt: validExp}},
		{"inline pgp encryption", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, EncryptionURLs: []string{"-----BEGIN PGP PUBLIC KEY BLOCK-----"}, ExpiresAt: validExp}},
		{"past expires", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, ExpiresAt: now.Add(-time.Hour).UnixMilli()}},
		{"too far expires", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, ExpiresAt: now.Add(400 * 24 * time.Hour).UnixMilli()}},
		{"reserved ext field", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, ExtFields: []ExtField{{Name: "Expires", Value: "2099-01-01T00:00:00Z"}}, ExpiresAt: validExp}},
		{"bad language tag", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, PreferredLanguages: "en, 123bad", ExpiresAt: validExp}},
		{"oversized file", Document{Enabled: true, Contacts: []string{"mailto:a@b.test"}, Comments: []string{strings.Repeat("a", MaxFileBytes+1)}, ExpiresAt: validExp}},
	}
	for _, tc := range badDocs {
		if _, err := NormalizeAndValidate(tc.doc, now); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestManagedSignAndPresignedVerification(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	pub, priv, _, _, err := pgplib.GenerateKey("Sec", "sec@hermex.test", pgplib.AlgoCurve25519, "pw-test", 365)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubEnt, _, err := pgplib.ParsePublicKey(pub)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	doc := Document{
		Enabled: true, SignMode: SignModeManaged, AutoCanonical: true, PublishEncryptionURL: true,
		Contacts:           []string{"mailto:sec@hermex.test", "https://hermex.test/sec"},
		EncryptionURLs:     []string{"openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f"},
		PreferredLanguages: "en, tr",
		ExpiresAt:          now.Add(180 * 24 * time.Hour).UnixMilli(),
		PublicKeyArmor:     pub,
	}
	signed, err := RenderAndSignWithArmor(doc, "mail.hermex.test", priv, "pw-test", now)
	if err != nil {
		t.Fatalf("RenderAndSignWithArmor: %v", err)
	}
	assertSignedOutputValid(t, signed, pubEnt)

	presigned := Document{Enabled: true, SignMode: SignModePresigned, PresignedBody: string(signed), PublicKeyArmor: pub}
	if _, err := NormalizeAndValidate(presigned, now); err != nil {
		t.Fatalf("valid presigned rejected: %v", err)
	}
	tampered := bytes.Replace(signed, []byte("sec@hermex.test"), []byte("evil@attacker.test"), 1)
	if _, err := NormalizeAndValidate(Document{Enabled: true, SignMode: SignModePresigned, PresignedBody: string(tampered), PublicKeyArmor: pub}, now); err == nil {
		t.Fatal("expected tampered presigned signature rejection")
	}
}

func assertSignedOutputValid(t *testing.T, signed []byte, pubEnt *pgpcrypto.Entity) {
	t.Helper()
	ver, err := pgplib.Verify(signed, pgpcrypto.EntityList{pubEnt})
	if err != nil || !ver.Verified {
		t.Fatalf("signature verify failed: %+v %v", ver, err)
	}
	text := string(signed)
	if !strings.Contains(text, "Canonical: https://mail.hermex.test/.well-known/security.txt\r\n") {
		t.Fatalf("missing Canonical line: %s", text)
	}
	if !strings.Contains(text, "Encryption: https://mail.hermex.test/.well-known/security-pgp-key.asc\r\n") {
		t.Fatalf("missing Encryption line: %s", text)
	}
}
