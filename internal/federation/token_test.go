package federation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func testEd25519KeyPair(t *testing.T) (pubPEM, privPEM string, pub ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	return pubPEM, privPEM, pub
}

func TestHMACSignVerifyAndRotation(t *testing.T) {
	now := time.Now().UTC().Unix()
	claims := TokenClaims{
		Issuer:   "alpha.example",
		Audience: "beta.example",
		Subject:  "alice@alpha.example",
		Target:   "bob@beta.example",
		Detail:   DetailAvailabilityOnly,
		JTI:      "jti-hmac-1",
		IssuedAt: now,
		Expires:  now + 120,
	}
	tok, err := SignHMAC(claims, "old-secret-123456")
	if err != nil {
		t.Fatalf("SignHMAC failed: %v", err)
	}
	got, err := VerifyHMAC(tok, "new-secret-654321", "old-secret-123456", "beta.example", "alpha.example", now, 30)
	if err != nil {
		t.Fatalf("VerifyHMAC with prev secret failed: %v", err)
	}
	if got.Target != "bob@beta.example" {
		t.Fatalf("unexpected target: %q", got.Target)
	}
	if _, err := VerifyHMAC(tok, "wrong-a", "wrong-b", "beta.example", "alpha.example", now, 30); err == nil {
		t.Fatal("expected error for wrong secret")
	}
	if _, err := VerifyHMAC(tok, "old-secret-123456", "", "other.example", "alpha.example", now, 30); err == nil {
		t.Fatal("expected error for audience mismatch")
	}
	if _, err := VerifyHMAC(tok, "old-secret-123456", "", "beta.example", "alpha.example", now+200, 30); err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestEd25519SignVerifyAndAlgConfusion(t *testing.T) {
	pubPEM, privPEM, pub := testEd25519KeyPair(t)
	now := NowUnix()
	claims := TokenClaims{
		Issuer:   "alpha.example",
		Audience: "beta.example",
		Subject:  "alice@alpha.example",
		Target:   "bob@beta.example",
		JTI:      "jti-ed-1",
		IssuedAt: now,
		Expires:  now + 60,
	}
	tok, err := SignEd25519(claims, "kid-1", privPEM)
	if err != nil {
		t.Fatalf("SignEd25519 failed: %v", err)
	}
	if _, err := VerifyEd25519(tok, pub, "beta.example", "alpha.example", now, 30); err != nil {
		t.Fatalf("VerifyEd25519 failed: %v", err)
	}
	if _, err := VerifyHMAC(tok, "secret", "", "beta.example", "alpha.example", now, 30); err == nil {
		t.Fatal("expected HS256 verifier to reject EdDSA token")
	}
	hmacTok, err := SignHMAC(claims, "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEd25519(hmacTok, pub, "beta.example", "alpha.example", now, 30); err == nil {
		t.Fatal("expected EdDSA verifier to reject HS256 token")
	}
	assertJWKAndUnsignedRejected(t, pubPEM, tok, now)
}

func assertJWKAndUnsignedRejected(t *testing.T, pubPEM, tok string, now int64) {
	t.Helper()
	jwk, err := PublicJWK("kid-1", pubPEM)
	if err != nil {
		t.Fatalf("PublicJWK failed: %v", err)
	}
	if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" || jwk["x"] == "" {
		t.Fatalf("unexpected jwk: %#v", jwk)
	}
	if _, err := VerifyHMAC("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.", "s", "", "", "", now, 30); err == nil {
		t.Fatal("expected alg=none rejection")
	}
	if strings.Contains(tok, "PRIVATE KEY") {
		t.Fatal("token leaked private key")
	}
}

func TestReplayCache(t *testing.T) {
	rc := NewReplayCache()
	now := int64(1000)
	if !rc.Claim("abc", 1060, now) {
		t.Fatal("first claim should succeed")
	}
	if rc.Claim("abc", 1060, now+10) {
		t.Fatal("duplicate claim should fail")
	}
	if !rc.Claim("abc", 1200, now+70) {
		t.Fatal("expired jti should be reclaimable")
	}
	if rc.Claim("", 1200, now) {
		t.Fatal("empty jti must be rejected")
	}
}
