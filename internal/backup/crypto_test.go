package backup

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func TestEncryptDecryptRoundTripMultiChunk(t *testing.T) {
	for _, size := range []int{0, 1, 1023, 1024, 1025, 4096 + 17} {
		plain := make([]byte, size)
		if _, err := rand.Read(plain); err != nil {
			t.Fatal(err)
		}
		var enc bytes.Buffer
		if _, err := encryptStreamWithParams(&enc, bytes.NewReader(plain), "strong-passphrase!", 1024, 1, 8192, 1); err != nil {
			t.Fatalf("encrypt size=%d: %v", size, err)
		}
		var dec bytes.Buffer
		if err := DecryptStream(&dec, bytes.NewReader(enc.Bytes()), "strong-passphrase!"); err != nil {
			t.Fatalf("decrypt size=%d: %v", size, err)
		}
		if !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("roundtrip mismatch for size=%d", size)
		}
	}
}

func TestDecryptRejectsTamperedHostileStreams(t *testing.T) {
	plain := bytes.Repeat([]byte("hermex-backup-secret-mail-payload-"), 100)
	var enc bytes.Buffer
	if _, err := encryptStreamWithParams(&enc, bytes.NewReader(plain), "right-pass", 512, 1, 8192, 1); err != nil {
		t.Fatal(err)
	}
	cipherBytes := enc.Bytes()

	// Wrong passphrase fails tag authentication.
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(cipherBytes), "wrong-pass"); err == nil {
		t.Fatal("expected error with wrong passphrase")
	}

	// Corrupt ciphertext byte fails tag authentication.
	corrupt := append([]byte(nil), cipherBytes...)
	corrupt[len(corrupt)-5] ^= 0xFF
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(corrupt), "right-pass"); err == nil {
		t.Fatal("expected error with tampered ciphertext")
	}

	// Flipping chunk final flag breaks AEAD AAD authentication.
	flipped := append([]byte(nil), cipherBytes...)
	flipped[headerSize] ^= 1
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(flipped), "right-pass"); err == nil {
		t.Fatal("expected error when final flag bit is flipped")
	}

	// Appending trailing garbage after final chunk fails verifyStreamEOF.
	extended := append(append([]byte(nil), cipherBytes...), 0x00)
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(extended), "right-pass"); err == nil {
		t.Fatal("expected error with trailing bytes")
	}

	// Oversized parameters in forged header are rejected before Argon2 allocation.
	forged := append([]byte(nil), cipherBytes...)
	binary.BigEndian.PutUint32(forged[48:52], 999999999)
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(forged), "right-pass"); err == nil {
		t.Fatal("expected error with hostile Argon2 memory header parameter")
	}
}
