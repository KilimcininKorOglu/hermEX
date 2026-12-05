package objectstore

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"hermex/internal/mapi"
	pgplib "hermex/internal/openpgp"
)

// TestOpenPGPEncryptedIsServedVerbatim proves an OpenPGP/MIME encrypted message is
// served as it arrived. Re-synthesized, it lost its multipart/encrypted type and
// protocol, and no OpenPGP client could open it.
func TestOpenPGPEncryptedIsServedVerbatim(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, st)
	raw := []byte("From: sender@example.org\r\nTo: recipient@example.org\r\nSubject: sealed\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b\"\r\n\r\n" +
		"--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n" +
		"--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nx\r\n-----END PGP MESSAGE-----\r\n--b--\r\n")
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), info.UID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("served form differs from the arrival bytes:\n%s", got)
	}

	// The eml file is a cache: with it gone the message is rebuilt from the store,
	// and the encrypted form must still come back byte for byte.
	mustNoErr(t, "drop the eml cache", os.Remove(st.emlPath(midString(uint64(info.ID)))))
	again, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), info.UID)
	mustNoErr(t, "read after the cache drop", err)
	if !bytes.Equal(again, raw) {
		t.Errorf("served form after the cache drop differs from the arrival bytes:\n%s", again)
	}
}

func TestOpenPGPRealCiphertextDecryptionAfterCacheDrop(t *testing.T) {
	aPub, aPriv, _, _, err := pgplib.GenerateKey("Alice", "alice@hermex.test", pgplib.AlgoCurve25519, "apass", 0)
	mustNoErr(t, "gen alice", err)
	bPub, bPriv, _, _, err := pgplib.GenerateKey("Bob", "bob@hermex.test", pgplib.AlgoCurve25519, "bpass", 0)
	mustNoErr(t, "gen bob", err)
	aPubEnt, _, err := pgplib.ParsePublicKey(aPub)
	mustNoErr(t, "parse alice pub", err)
	aSec, _, err := pgplib.ParsePrivateKey(aPriv, "apass")
	mustNoErr(t, "parse alice priv", err)
	bPubEnt, _, err := pgplib.ParsePublicKey(bPub)
	mustNoErr(t, "parse bob pub", err)
	bSec, _, err := pgplib.ParsePrivateKey(bPriv, "bpass")
	mustNoErr(t, "parse bob priv", err)

	inner := []byte("Content-Type: text/plain; charset=utf-8\r\n\r\nVerbatim OpenPGP secret\r\n")
	enc, err := pgplib.SignAndEncrypt(inner, aSec, []*openpgp.Entity{bPubEnt, aPubEnt})
	mustNoErr(t, "SignAndEncrypt", err)
	raw := append([]byte("From: alice@hermex.test\r\nTo: bob@hermex.test\r\nSubject: Sealed\r\nMIME-Version: 1.0\r\n"), enc...)

	st, err := Open(t.TempDir())
	mustNoErr(t, "open store", err)
	defer mustClose(t, st)
	info, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), raw, time.Now(), 0)
	mustNoErr(t, "append", err)
	mustNoErr(t, "drop eml", os.Remove(st.emlPath(midString(uint64(info.ID)))))

	got, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), info.UID)
	mustNoErr(t, "read verbatim", err)
	dr, err := pgplib.Decrypt(got, bSec, openpgp.EntityList{aPubEnt})
	if err != nil || !dr.Signed || !dr.Verified || !bytes.Contains(dr.Plaintext, []byte("Verbatim OpenPGP secret")) {
		t.Fatalf("Decrypt after store rebuild failed: dr=%+v err=%v", dr, err)
	}
}
