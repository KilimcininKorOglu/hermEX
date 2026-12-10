package smime

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/smallstep/pkcs7"
)

// envelopeNames reports whether an enveloped entity this package produced carries
// the given content-encryption algorithm, read straight out of its DER.
func envelopeNames(t *testing.T, enc []byte, oid asn1.ObjectIdentifier) bool {
	t.Helper()
	_, body, ok := bytes.Cut(canonicalizeCRLF(enc), []byte("\r\n\r\n"))
	if !ok {
		t.Fatal("the envelope has no body")
	}
	der, err := decodeBase64Body(body)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(der, encoded)
}

// TestDecryptFollowsTheSendersCipher proves the decryptor handles both S/MIME 4.0
// AES-256-GCM AuthEnvelopedData and legacy RFC 5751 AES-256-CBC EnvelopedData.
func TestDecryptFollowsTheSendersCipher(t *testing.T) {
	id := newIdentity(t)
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\ncipher-agility marker\r\n")

	encCBC, err := EncryptWithCipher(inner, []*x509.Certificate{id.cert}, CipherAES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	if !envelopeNames(t, encCBC, pkcs7.OIDEncryptionAlgorithmAES256CBC) {
		t.Fatal("CBC envelope missing AES-256-CBC OID")
	}
	gotCBC, err := Decrypt(encCBC, id.cert, id.key)
	if err != nil || !bytes.Equal(gotCBC, inner) {
		t.Fatalf("decrypt CBC = (%q, %v), want %q", gotCBC, err, inner)
	}

	encGCM, err := EncryptWithCipher(inner, []*x509.Certificate{id.cert}, CipherAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	if !envelopeNames(t, encGCM, oidAES256GCM) {
		t.Fatal("GCM envelope missing AES-256-GCM OID")
	}
	gotGCM, err := Decrypt(encGCM, id.cert, id.key)
	if err != nil || !bytes.Equal(gotGCM, inner) {
		t.Fatalf("decrypt GCM = (%q, %v), want %q", gotGCM, err, inner)
	}
}

// TestOutgoingCipherDefaultsToSMIME4AESGCM pins that outbound Encrypt uses
// S/MIME 4.0 AES-256-GCM AuthEnvelopedData by default.
func TestOutgoingCipherDefaultsToSMIME4AESGCM(t *testing.T) {
	id := newIdentity(t)
	enc, err := Encrypt([]byte("Content-Type: text/plain\r\n\r\ngcm default\r\n"), []*x509.Certificate{id.cert})
	if err != nil {
		t.Fatal(err)
	}
	if !envelopeNames(t, enc, oidCMSAuthEnvelopedData) || !envelopeNames(t, enc, oidAES256GCM) {
		t.Fatal("default Encrypt must emit AuthEnvelopedData with AES-256-GCM")
	}
}

// TestDecryptRevealsNothingAboutWhyItFailed is the property that keeps a padding
// oracle out of reach: every failure comes back as one opaque error, so a caller
// cannot tell a corrupted envelope from a wrong key from bad padding. The only
// caller discards the error entirely, but this pins the layer that would have to
// leak first.
func TestDecryptRevealsNothingAboutWhyItFailed(t *testing.T) {
	id := newIdentity(t)
	enc, err := Encrypt([]byte("Content-Type: text/plain\r\n\r\nbody\r\n"), []*x509.Certificate{id.cert})
	if err != nil {
		t.Fatal(err)
	}
	other := newIdentity(t)

	// A wrong key, and a corrupted envelope body, must be indistinguishable to
	// the caller: same error text, no detail about which check failed.
	wrongOut, wrongKey := Decrypt(enc, other.cert, other.key)
	corrupt := bytes.Replace(enc, []byte("MIME-Version: 1.0\r\n\r\n"), []byte("MIME-Version: 1.0\r\n\r\nAAAA"), 1)
	corruptOut, corrupted := Decrypt(corrupt, id.cert, id.key)

	if wrongKey == nil || corrupted == nil {
		t.Fatal("a bad decrypt succeeded")
	}
	if wrongKey.Error() != corrupted.Error() {
		t.Errorf("a wrong key and a corrupted envelope answer differently:\n%v\n%v", wrongKey, corrupted)
	}
	if wrongOut != nil || corruptOut != nil {
		t.Errorf("a failed decrypt returned content: %d and %d bytes", len(wrongOut), len(corruptOut))
	}
	for _, e := range []error{wrongKey, corrupted} {
		for _, leak := range []string{"padding", "pad", "block size", "authentication"} {
			if bytes.Contains(bytes.ToLower([]byte(e.Error())), []byte(leak)) {
				t.Errorf("the decrypt error names %q, which distinguishes why it failed: %v", leak, e)
			}
		}
	}
}
