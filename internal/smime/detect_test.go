package smime

import "testing"

func TestDetectSeparatesSMIMEFromOpenPGP(t *testing.T) {
	smimeSigned := []byte("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=s\r\n\r\n--s--\r\n")
	pgpSigned := []byte("Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=\"pgp-sha256\"; boundary=p\r\n\r\n--p--\r\n")
	pgpEncrypted := []byte("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=e\r\n\r\n--e--\r\n")

	cases := []struct {
		name                           string
		raw                            []byte
		signed, pgpSigned, enc, pgpEnc bool
	}{
		{"smime-signed", smimeSigned, true, false, false, false},
		{"pgp-signed", pgpSigned, false, true, false, false},
		{"pgp-encrypted", pgpEncrypted, false, false, false, true},
	}
	for _, tc := range cases {
		if IsSigned(tc.raw) != tc.signed || IsOpenPGPSigned(tc.raw) != tc.pgpSigned {
			t.Fatalf("%s signed mismatch: IsSigned=%v IsOpenPGPSigned=%v", tc.name, IsSigned(tc.raw), IsOpenPGPSigned(tc.raw))
		}
		if IsEncrypted(tc.raw) != tc.enc || IsOpenPGPEncrypted(tc.raw) != tc.pgpEnc || !IsSMIME(tc.raw) {
			t.Fatalf("%s encrypted mismatch: IsEncrypted=%v IsOpenPGPEncrypted=%v IsSMIME=%v", tc.name, IsEncrypted(tc.raw), IsOpenPGPEncrypted(tc.raw), IsSMIME(tc.raw))
		}
	}
}
