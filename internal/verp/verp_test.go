package verp

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestFormatAndVerifyVERPToken(t *testing.T) {
	// Source: VERP envelope spec (RFC 5321 <=64-byte local part, recipient privacy, HMAC-SHA256, case-insensitive, TTL).
	secret, err := DeriveKey([]byte("master-test-secret-0123456789"))
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	addr, err := Format(42, "Example.COM", secret, now)
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	local, dom, ok := splitAddress(addr)
	if !ok || len(local) > 64 || dom != "example.com" || !IsVERP(addr) {
		t.Fatalf("unexpected formatted VERP address %q", addr)
	}
	id, gotDom, err := Verify(strings.ToUpper(addr), secret, now.Add(time.Hour), 14*24*time.Hour)
	if err != nil || id != 42 || gotDom != "example.com" {
		t.Fatalf("Verify(upper) = (%d, %q, %v), want (42, example.com, nil)", id, gotDom, err)
	}
	assertHostileVERPTokensRejected(t, addr, secret, now)
}

func assertHostileVERPTokensRejected(t *testing.T, addr string, secret []byte, now time.Time) {
	t.Helper()
	if id, dom, err := Verify(addr, []byte("wrong-secret-0123456789"), now, 14*24*time.Hour); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong secret = (%d, %q, %v), want ErrInvalidToken", id, dom, err)
	}
	swapped := strings.Replace(addr, "@example.com", "@other.com", 1)
	if id, dom, err := Verify(swapped, secret, now, 14*24*time.Hour); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("swapped domain = (%d, %q, %v), want ErrInvalidToken", id, dom, err)
	}
	if id, dom, err := Verify(addr, secret, now.Add(15*24*time.Hour), 14*24*time.Hour); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expired token = (%d, %q, %v), want ErrExpiredToken", id, dom, err)
	}
	if id, dom, err := Verify(addr, secret, now.Add(-10*time.Minute), 14*24*time.Hour); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("future token = (%d, %q, %v), want ErrInvalidToken", id, dom, err)
	}
	tampered := strings.Replace(addr, "vrp=42=", "vrp=43=", 1)
	if id, dom, err := Verify(tampered, secret, now, 14*24*time.Hour); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered id = (%d, %q, %v), want ErrInvalidToken", id, dom, err)
	}
}

func TestParseDSNStatusHardVsSoft(t *testing.T) {
	// Source: RFC 3464 message/delivery-status classification (permanent 5xx failed vs transient 4xx delayed vs unstructured).
	hardRaw := []byte("From: mailer-daemon@remote.example\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=b1\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain\r\n\r\nFailed.\r\n" +
		"--b1\r\nContent-Type: message/delivery-status\r\n\r\n" +
		"Reporting-MTA: dns; remote.example\r\n\r\n" +
		"Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\n" +
		"--b1--\r\n")
	hard := ParseDSNStatus(hardRaw)
	if !hard.Found || !hard.IsHard || hard.SMTPCode != 550 || hard.EnhancedStatus != "5.1.1" {
		t.Fatalf("hard DSN = %+v, want Found=true IsHard=true 550 5.1.1", hard)
	}

	softRaw := []byte("From: mailer-daemon@remote.example\r\n" +
		"Content-Type: multipart/report; report-type=delivery-status; boundary=b2\r\n\r\n" +
		"--b2\r\nContent-Type: message/delivery-status\r\n\r\n" +
		"Action: delayed\r\nStatus: 4.4.1\r\nDiagnostic-Code: smtp; 451 4.4.1 Try again\r\n" +
		"--b2--\r\n")
	soft := ParseDSNStatus(softRaw)
	if !soft.Found || soft.IsHard || soft.EnhancedStatus != "4.4.1" {
		t.Fatalf("soft DSN = %+v, want Found=true IsHard=false 4.4.1", soft)
	}

	oofRaw := []byte("From: user@remote.example\r\nContent-Type: text/plain\r\n\r\nOut of office\r\n")
	oof := ParseDSNStatus(oofRaw)
	if oof.Found || oof.IsHard {
		t.Fatalf("unstructured OOF = %+v, want Found=false IsHard=false", oof)
	}
}

func TestParseSMTPReplyStatus(t *testing.T) {
	// Source: RFC 5321 / RFC 3463 permanent 5xx vs transient 4xx classification.
	code, enh, hard := ParseSMTPReplyStatus("550 5.1.1 <x@y.test>: Recipient address rejected")
	if code != 550 || enh != "5.1.1" || !hard {
		t.Fatalf("550 reply = (%d, %q, %v)", code, enh, hard)
	}
	code, enh, hard = ParseSMTPReplyStatus("451 4.4.1 connection timed out")
	if code != 451 || enh != "4.4.1" || hard {
		t.Fatalf("451 reply = (%d, %q, %v)", code, enh, hard)
	}
}
