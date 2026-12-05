package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func makeClientDataJSON(typ, challenge, origin string, crossOrigin bool) string {
	raw, err := json.Marshal(map[string]any{
		"type":        typ,
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": crossOrigin,
	})
	if err != nil {
		panic(err)
	}
	return b64u(raw)
}

func encodeEC2COSE(alg int64, crv int64, pub *ecdsa.PublicKey, coordLen int) []byte {
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 1+2*coordLen {
		panic("invalid ec public key bytes")
	}
	out, err := EncodeCBOR(map[int64]any{
		coseKeyType: ktyEC2,
		coseKeyAlg:  alg,
		coseParam1:  crv,
		coseParam2:  raw[1 : 1+coordLen],
		coseParam3:  raw[1+coordLen:],
	})
	if err != nil {
		panic(err)
	}
	return out
}

func encodeEd25519COSE(pub ed25519.PublicKey) []byte {
	out, err := EncodeCBOR(map[int64]any{
		coseKeyType: ktyOKP,
		coseKeyAlg:  AlgEdDSA,
		coseParam1:  crvEd25519,
		coseParam2:  []byte(pub),
	})
	if err != nil {
		panic(err)
	}
	return out
}

func encodeRSACOSE(pub *rsa.PublicKey) []byte {
	e := big.NewInt(int64(pub.E)).Bytes()
	out, err := EncodeCBOR(map[int64]any{
		coseKeyType: ktyRSA,
		coseKeyAlg:  AlgRS256,
		coseParam1:  pub.N.Bytes(),
		coseParam2:  e,
	})
	if err != nil {
		panic(err)
	}
	return out
}

func buildAuthData(rpID string, flags byte, signCount uint32, credID, coseKey []byte) []byte {
	hash := sha256.Sum256([]byte(rpID))
	ad := make([]byte, 0, 37+len(credID)+len(coseKey)+20)
	ad = append(ad, hash[:]...)
	ad = append(ad, flags)
	ad = binary.BigEndian.AppendUint32(ad, signCount)
	if len(credID) > 0 {
		var aaguid [16]byte
		aaguid[0] = 0xaa
		ad = append(ad, aaguid[:]...)
		ad = binary.BigEndian.AppendUint16(ad, uint16(len(credID)))
		ad = append(ad, credID...)
		ad = append(ad, coseKey...)
	}
	return ad
}

func buildAttestation(fmtName string, attStmt map[string]any, ad []byte) string {
	obj, err := EncodeCBOR(map[string]any{
		"fmt":      fmtName,
		"attStmt":  attStmt,
		"authData": ad,
	})
	if err != nil {
		panic(err)
	}
	return b64u(obj)
}

func makeRegistrationResp(credID []byte, attObj, clientData string) RegistrationResponse {
	var resp RegistrationResponse
	resp.ID = b64u(credID)
	resp.RawID = b64u(credID)
	resp.Type = "public-key"
	resp.Transports = []string{"internal", "hybrid"}
	resp.Response.ClientDataJSON = clientData
	resp.Response.AttestationObject = attObj
	return resp
}

func makeAssertionResp(credID, ad []byte, clientData string, sig, userHandle []byte) AssertionResponse {
	var resp AssertionResponse
	resp.ID = b64u(credID)
	resp.RawID = b64u(credID)
	resp.Type = "public-key"
	resp.Response.ClientDataJSON = clientData
	resp.Response.AuthenticatorData = b64u(ad)
	resp.Response.Signature = b64u(sig)
	if len(userHandle) > 0 {
		resp.Response.UserHandle = b64u(userHandle)
	}
	return resp
}

func signAssertionES256(t *testing.T, priv *ecdsa.PrivateKey, ad []byte, cdB64 string) []byte {
	t.Helper()
	cdRaw, err := decodeB64URL(cdB64, "clientDataJSON")
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdRaw)
	sum := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestResolveRP(t *testing.T) {
	cases := []struct {
		name       string
		host       string
		secure     bool
		withTLS    bool
		wantRPID   string
		wantOrigin string
		wantErr    bool
	}{
		{name: "webmail domain", host: "mail.hermesdns.com", secure: true, wantRPID: "hermesdns.com", wantOrigin: "https://mail.hermesdns.com"},
		{name: "admin shares domain rp", host: "admin.hermesdns.com", secure: true, wantRPID: "hermesdns.com", wantOrigin: "https://admin.hermesdns.com"},
		{name: "multi-part tld", host: "mail.sanalofis.com.tr", withTLS: true, wantRPID: "sanalofis.com.tr", wantOrigin: "https://mail.sanalofis.com.tr"},
		{name: "localhost http", host: "localhost:8144", secure: false, wantRPID: "localhost", wantOrigin: "http://localhost:8144"},
		{name: "localhost https", host: "localhost:8450", secure: true, wantRPID: "localhost", wantOrigin: "https://localhost:8450"},
		{name: "custom tld subdomain", host: "mail.acme.test", secure: true, wantRPID: "acme.test", wantOrigin: "https://mail.acme.test"},
		{name: "non-local behind gateway tls termination", host: "mail.hermesdns.com", secure: false, wantRPID: "hermesdns.com", wantOrigin: "https://mail.hermesdns.com"},
		{name: "ip disallowed", host: "127.0.0.1:8080", secure: true, wantErr: true},
		{name: "ipv6 disallowed", host: "[::1]:8080", secure: true, wantErr: true},
		{name: "empty host", host: "", secure: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Host = tc.host
			if tc.withTLS {
				req.TLS = &tls.ConnectionState{}
			}
			got, err := ResolveRP(req, tc.secure, "hermEX")
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidRP) {
					t.Fatalf("got err=%v, want ErrInvalidRP", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got.ID != tc.wantRPID || got.Origin != tc.wantOrigin {
				t.Fatalf("got %+v, want rpID=%q origin=%q", got, tc.wantRPID, tc.wantOrigin)
			}
		})
	}
}

func TestVerifyRegistrationAndAssertionES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte("cred-es256-1")
	cose := encodeEC2COSE(AlgES256, crvP256, &priv.PublicKey, 32)
	chal := mustChallenge(t)
	rpID := "hermesdns.com"
	origin := "https://mail.hermesdns.com"
	ad := buildAuthData(rpID, flagUP|flagUV|flagAT|flagBE|flagBS, 0, credID, cose)
	cd := makeClientDataJSON("webauthn.create", chal, origin, false)
	vc, err := VerifyRegistration(makeRegistrationResp(credID, buildAttestation("none", map[string]any{}, ad), cd), chal, rpID, origin, false)
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}
	if vc.Alg != AlgES256 || !vc.BackupEligible || !vc.BackupState {
		t.Fatalf("unexpected verified credential: %+v", vc)
	}

	// Sibling subdomain sharing the registrable RP ID verifies the same passkey.
	chal2 := mustChallenge(t)
	adminOrigin := "https://admin.hermesdns.com"
	cd2 := makeClientDataJSON("webauthn.get", chal2, adminOrigin, false)
	ad2 := buildAuthData(rpID, flagUP|flagUV, 1, nil, nil)
	sig := signAssertionES256(t, priv, ad2, cd2)
	stored := StoredCredential{CredentialID: vc.CredentialID, PublicKey: vc.PublicKey, Alg: vc.Alg, SignCount: vc.SignCount}
	va, err := VerifyAssertion(makeAssertionResp(credID, ad2, cd2, sig, []byte("u1")), stored, chal2, rpID, adminOrigin, true)
	if err != nil {
		t.Fatalf("VerifyAssertion: %v", err)
	}
	if va.SignCount != 1 || !va.UserVerified {
		t.Fatalf("unexpected assertion result: %+v", va)
	}
}

func mustChallenge(t *testing.T) string {
	t.Helper()
	chal, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	return chal
}

func TestVerifyAlgorithmsEdDSAAndRS256(t *testing.T) {
	pubEd, privEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifyAlgorithmRoundTrip(t, AlgEdDSA, []byte("cred-ed"), encodeEd25519COSE(pubEd), func(msg []byte) []byte {
		return ed25519.Sign(privEd, msg)
	})

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	verifyAlgorithmRoundTrip(t, AlgRS256, []byte("cred-rsa"), encodeRSACOSE(&rsaPriv.PublicKey), func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		sig, signErr := rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA256, h[:])
		if signErr != nil {
			t.Fatal(signErr)
		}
		return sig
	})
}

func verifyAlgorithmRoundTrip(t *testing.T, wantAlg int64, credID, cose []byte, signFn func([]byte) []byte) {
	t.Helper()
	rpID := "acme.test"
	origin := "https://mail.acme.test"
	chal, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	ad := buildAuthData(rpID, flagUP|flagUV|flagAT, 0, credID, cose)
	cd := makeClientDataJSON("webauthn.create", chal, origin, false)
	vc, err := VerifyRegistration(makeRegistrationResp(credID, buildAttestation("none", map[string]any{}, ad), cd), chal, rpID, origin, false)
	if err != nil {
		t.Fatalf("VerifyRegistration(%d): %v", wantAlg, err)
	}
	if vc.Alg != wantAlg {
		t.Fatalf("alg = %d, want %d", vc.Alg, wantAlg)
	}
	chal2, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	cd2 := makeClientDataJSON("webauthn.get", chal2, origin, false)
	cd2Raw, err := decodeB64URL(cd2, "clientDataJSON")
	if err != nil {
		t.Fatal(err)
	}
	ad2 := buildAuthData(rpID, flagUP|flagUV, 0, nil, nil)
	cd2Hash := sha256.Sum256(cd2Raw)
	sig := signFn(append(append([]byte{}, ad2...), cd2Hash[:]...))
	stored := StoredCredential{CredentialID: vc.CredentialID, PublicKey: vc.PublicKey, Alg: vc.Alg, SignCount: 0}
	if _, err := VerifyAssertion(makeAssertionResp(credID, ad2, cd2, sig, nil), stored, chal2, rpID, origin, true); err != nil {
		t.Fatalf("VerifyAssertion(%d): %v", wantAlg, err)
	}
}

func TestAttestationPackedAndU2F(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte("cred-packed")
	cose := encodeEC2COSE(AlgES256, crvP256, &priv.PublicKey, 32)
	rpID := "acme.test"
	origin := "https://mail.acme.test"
	chal := mustChallenge(t)
	cd := makeClientDataJSON("webauthn.create", chal, origin, false)
	ad := buildAuthData(rpID, flagUP|flagUV|flagAT, 1, credID, cose)
	selfSig := signAssertionES256(t, priv, ad, cd)
	attSelf := buildAttestation("packed", map[string]any{"alg": AlgES256, "sig": selfSig}, ad)
	if _, err := VerifyRegistration(makeRegistrationResp(credID, attSelf, cd), chal, rpID, origin, false); err != nil {
		t.Fatalf("packed self attestation: %v", err)
	}
	verifyU2FAttestationTest(t, priv, credID, rpID, origin, chal, cd, ad)
}

func verifyU2FAttestationTest(t *testing.T, priv *ecdsa.PrivateKey, credID []byte, rpID, origin, chal, cd string, ad []byte) {
	t.Helper()
	attPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-u2f"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &attPriv.PublicKey, attPriv)
	if err != nil {
		t.Fatal(err)
	}
	cdRaw, err := decodeB64URL(cd, "clientDataJSON")
	if err != nil {
		t.Fatal(err)
	}
	cdHash := sha256.Sum256(cdRaw)
	rpHash := sha256.Sum256([]byte(rpID))
	u2fPub, err := priv.PublicKey.Bytes()
	if err != nil || len(u2fPub) != 65 {
		t.Fatal(err)
	}
	verData := append([]byte{0x00}, rpHash[:]...)
	verData = append(verData, cdHash[:]...)
	verData = append(verData, credID...)
	verData = append(verData, u2fPub...)
	u2fSum := sha256.Sum256(verData)
	u2fSig, err := ecdsa.SignASN1(rand.Reader, attPriv, u2fSum[:])
	if err != nil {
		t.Fatal(err)
	}
	attU2F := buildAttestation("fido-u2f", map[string]any{"x5c": []any{certDER}, "sig": u2fSig}, ad)
	if _, err := VerifyRegistration(makeRegistrationResp(credID, attU2F, cd), chal, rpID, origin, false); err != nil {
		t.Fatalf("fido-u2f attestation: %v", err)
	}
}

func TestAdversarialWebAuthnRejections(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := []byte("cred-adv")
	cose := encodeEC2COSE(AlgES256, crvP256, &priv.PublicKey, 32)
	rpID := "acme.test"
	origin := "https://mail.acme.test"
	chal, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	stored := StoredCredential{CredentialID: credID, PublicKey: cose, Alg: AlgES256, SignCount: 5}

	assertRejected := func(name string, ad []byte, cd string, st StoredCredential, requireUV bool, wantErr error) {
		t.Helper()
		sig := signAssertionES256(t, priv, ad, cd)
		_, got := VerifyAssertion(makeAssertionResp(credID, ad, cd, sig, nil), st, chal, rpID, origin, requireUV)
		if !errors.Is(got, wantErr) {
			t.Fatalf("%s: got err=%v, want %v", name, got, wantErr)
		}
	}

	assertRejected("wrong origin", buildAuthData(rpID, flagUP|flagUV, 6, nil, nil), makeClientDataJSON("webauthn.get", chal, "https://evil.test", false), stored, false, ErrVerification)
	assertRejected("crossOrigin true", buildAuthData(rpID, flagUP|flagUV, 6, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, true), stored, false, ErrVerification)
	assertRejected("wrong challenge", buildAuthData(rpID, flagUP|flagUV, 6, nil, nil), makeClientDataJSON("webauthn.get", "other", origin, false), stored, false, ErrVerification)
	assertRejected("wrong rpIdHash", buildAuthData("evil.test", flagUP|flagUV, 6, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, false), stored, false, ErrVerification)
	assertRejected("UP unset", buildAuthData(rpID, flagUV, 6, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, false), stored, false, ErrVerification)
	assertRejected("UV unset when required", buildAuthData(rpID, flagUP, 6, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, false), stored, true, ErrVerification)
	assertRejected("signCount rollback", buildAuthData(rpID, flagUP|flagUV, 4, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, false), stored, true, ErrSignCountRegression)
	assertRejected("signCount frozen", buildAuthData(rpID, flagUP|flagUV, 5, nil, nil), makeClientDataJSON("webauthn.get", chal, origin, false), stored, true, ErrSignCountRegression)

	// Deep CBOR bomb must be rejected safely.
	bomb := make([]byte, maxCBORDepth+3)
	for i := range bomb {
		bomb[i] = 0x81 // 1-element array
	}
	if _, err := DecodeCBOR(bomb); !errors.Is(err, ErrInvalidCBOR) {
		t.Fatalf("CBOR bomb err = %v, want ErrInvalidCBOR", err)
	}

	// Weak 1024-bit RSA key must be rejected.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCOSEPublicKey(encodeRSACOSE(&weakRSA.PublicKey)); !errors.Is(err, ErrUnsupportedCOSE) {
		t.Fatalf("weak RSA err = %v, want ErrUnsupportedCOSE", err)
	}
}
