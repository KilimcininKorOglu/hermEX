package docpreview

import (
	"strings"
	"testing"
	"time"
)

func TestOnlyOfficeJWTAndSignedFetchToken(t *testing.T) {
	now := time.Unix(1700000000, 0)
	secret := []byte("0123456789abcdef0123456789abcdef")
	tok := assertFetchTokenLifecycle(t, secret, now)
	assertOnlyOfficeConfigAndURL(t, tok)
}

func assertFetchTokenLifecycle(t *testing.T, secret []byte, now time.Time) string {
	t.Helper()
	tok, err := SignFetchToken(FetchClaims{
		MailID:  "inbox:7",
		Index:   1,
		Mailbox: "/var/mail/alice",
		Exp:     now.Add(SignedFetchTTL).Unix(),
	}, secret)
	if err != nil {
		t.Fatalf("SignFetchToken: %v", err)
	}
	got, err := VerifyFetchToken(tok, secret, now)
	if err != nil || got.MailID != "inbox:7" || got.Index != 1 {
		t.Fatalf("VerifyFetchToken = (%+v, %v)", got, err)
	}
	if _, err := VerifyFetchToken(tok+"x", secret, now); err == nil {
		t.Fatalf("expected tampered token rejected")
	}
	if _, err := VerifyFetchToken(tok, secret, now.Add(SignedFetchTTL+time.Second)); err == nil {
		t.Fatalf("expected expired token rejected")
	}
	return tok
}

func assertOnlyOfficeConfigAndURL(t *testing.T, tok string) {
	t.Helper()
	oo, err := BuildOnlyOfficeConfig("https://docs.acme.test/", "q4.docx", KindDocx, "https://mail.acme.test/api/v1/mail/attachment/signed/"+tok, "doc-key-1", "jwt-secret")
	if err != nil || oo == nil {
		t.Fatalf("BuildOnlyOfficeConfig = (%+v, %v)", oo, err)
	}
	if oo.ScriptURL != "https://docs.acme.test/web-apps/apps/api/documents/api.js" {
		t.Fatalf("ScriptURL = %q", oo.ScriptURL)
	}
	jwtTok, ok := oo.Config["token"].(string)
	if !ok || !VerifyHS256JWT(jwtTok, "jwt-secret") || VerifyHS256JWT(jwtTok, "wrong-secret") {
		t.Fatalf("JWT verification failed: %q", jwtTok)
	}
	if strings.Contains(jwtTok, "jwt-secret") {
		t.Fatalf("JWT leaked raw secret")
	}
	if err := ValidateOnlyOfficeURL("http://127.0.0.1:8080", false); err == nil {
		t.Fatalf("expected loopback URL rejected when allowInternal=false")
	}
	if err := ValidateOnlyOfficeURL("http://127.0.0.1:8080", true); err != nil {
		t.Fatalf("expected loopback URL allowed when allowInternal=true: %v", err)
	}
}
