package smime

import (
	"bytes"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestEncryptDecryptRoundTrip is the in-package check: an enveloped entity
// decrypts to the byte-identical inner content with the right key, and fails with
// the wrong key.
func TestEncryptDecryptRoundTrip(t *testing.T) {
	id := newIdentity(t)
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nSecret message body.\r\n")

	enc, err := Encrypt(inner, []*x509.Certificate{id.cert})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(enc, id.cert, id.key)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, inner) {
		t.Errorf("recovered content mismatch:\n got %q\nwant %q", got, inner)
	}

	// A different identity's key must not decrypt it, and the refusal returns no
	// content.
	other := newIdentity(t)
	if out, err := Decrypt(enc, other.cert, other.key); err == nil || out != nil {
		t.Errorf("Decrypt with the wrong key = %d bytes, %v; want nothing and an error", len(out), err)
	}

	// RFC 5652 6.1: enveloped-data has at least one recipient, so an envelope for
	// nobody is refused rather than written unreadable.
	if out, err := Encrypt(inner, nil); err == nil || out != nil {
		t.Errorf("Encrypt to no recipient = %d bytes, %v; want nothing and an error", len(out), err)
	}
}

// TestEncryptThenOpensslDecrypt proves openssl can decrypt both our default
// S/MIME 4.0 AES-256-GCM envelope (via openssl cms) and our AES-256-CBC
// envelope (via openssl smime).
func TestEncryptThenOpensslDecrypt(t *testing.T) {
	requireOpenssl(t)
	id := newIdentity(t)
	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nenvelope interop marker\r\n")

	encGCM, err := Encrypt(inner, []*x509.Certificate{id.cert})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	inGCM := filepath.Join(dir, "enc-gcm.eml")
	if err := os.WriteFile(inGCM, encGCM, 0o600); err != nil {
		t.Fatal(err)
	}
	outGCM, err := exec.Command("openssl", "cms", "-decrypt", "-in", inGCM, "-recip", id.certPath, "-inkey", id.keyPath).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl cms could not decrypt our AES-256-GCM envelope: %v\n%s", err, outGCM)
	}
	if !bytes.Contains(outGCM, []byte("envelope interop marker")) {
		t.Errorf("openssl cms decrypt output missing marker: %q", outGCM)
	}

	encCBC, err := EncryptWithCipher(inner, []*x509.Certificate{id.cert}, CipherAES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	inCBC := filepath.Join(dir, "enc-cbc.eml")
	if err := os.WriteFile(inCBC, encCBC, 0o600); err != nil {
		t.Fatal(err)
	}
	outCBC, err := exec.Command("openssl", "smime", "-decrypt", "-in", inCBC, "-recip", id.certPath, "-inkey", id.keyPath).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl smime could not decrypt our AES-256-CBC envelope: %v\n%s", err, outCBC)
	}
	if !bytes.Contains(outCBC, []byte("envelope interop marker")) {
		t.Errorf("openssl smime decrypt output missing marker: %q", outCBC)
	}
}

// TestOpensslEncryptThenDecrypt proves we decrypt both RFC 5751 AES-256-CBC and
// S/MIME 4.0 AES-256-GCM envelopes produced by openssl.
func TestOpensslEncryptThenDecrypt(t *testing.T) {
	requireOpenssl(t)
	id := newIdentity(t)
	dir := t.TempDir()
	innerPath := filepath.Join(dir, "inner.txt")
	if err := os.WriteFile(innerPath, []byte("openssl enveloped this marker\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"cbc", []string{"smime", "-encrypt", "-aes-256-cbc", "-in", innerPath}},
		{"gcm", []string{"cms", "-encrypt", "-aes-256-gcm", "-in", innerPath}},
	} {
		outPath := filepath.Join(dir, "enc-"+tc.name+".eml")
		args := append(tc.args, "-out", outPath, id.certPath)
		if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl encrypt (%s): %v\n%s", tc.name, err, out)
		}
		enc, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decrypt(enc, id.cert, id.key)
		if err != nil {
			t.Fatalf("Decrypt of openssl %s envelope failed: %v", tc.name, err)
		}
		if !bytes.Contains(got, []byte("openssl enveloped this marker")) {
			t.Errorf("%s recovered content missing marker: %q", tc.name, got)
		}
	}
}
