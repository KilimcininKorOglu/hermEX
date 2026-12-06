package smtp

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

type oauthAuthSession struct {
	authSession
	validTokens map[string]string
	lastUser    string
}

func (s *oauthAuthSession) AuthBearer(user, token string) bool {
	wantUser, ok := s.validTokens[token]
	if !ok || !strings.EqualFold(wantUser, user) {
		return false
	}
	s.authed = wantUser
	s.lastUser = wantUser
	return true
}

func (s *oauthAuthSession) OAuthAvailable() bool  { return true }
func (s *oauthAuthSession) OAuthHostname() string { return "mail.oauth.test" }

func b64SMTP(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSMTPOAuthLongJWTAndXOAUTH2Success(t *testing.T) {
	// Long 2048-byte token exceeds classic 512-byte SMTP DefaultMaxCommandLine!
	longTok := strings.Repeat("a", 2048)
	sess := &oauthAuthSession{validTokens: map[string]string{longTok: "alice@oauth.test"}}
	srv := startAuthServer(t, sess, 0)
	tr, tconn := dialTLS(t, srv.addr, srv.certPath)

	send(t, tconn, "EHLO client.test\r\n")
	msg := readCodedReply(t, tr, 250, "EHLO over TLS")
	if !strings.Contains(msg, "AUTH PLAIN LOGIN OAUTHBEARER XOAUTH2") {
		t.Fatalf("EHLO missing OAUTH2 mechs:\n%s", msg)
	}

	xo := b64SMTP("user=alice@oauth.test\x01auth=Bearer " + longTok + "\x01\x01")
	send(t, tconn, "AUTH XOAUTH2 "+xo+"\r\n")
	wantReplyPrefix(t, readCodedReply(t, tr, 235, "AUTH XOAUTH2 valid"), "2.7.0 ", "235 code")
	wantEq(t, sess.lastUser, "alice@oauth.test", "authenticated user")
}

func TestSMTPOAuthBearerContinuationAndErrorChallenge(t *testing.T) {
	sess := &oauthAuthSession{validTokens: map[string]string{"good-tok": "alice@oauth.test"}}
	srv := startAuthServer(t, sess, 0)
	tr, tconn := dialTLS(t, srv.addr, srv.certPath)

	send(t, tconn, "AUTH OAUTHBEARER\r\n")
	readCodedReply(t, tr, 334, "AUTH OAUTHBEARER initial challenge")
	ob := b64SMTP("n,a=alice@oauth.test,\x01host=mail.oauth.test\x01port=587\x01auth=Bearer good-tok\x01\x01")
	send(t, tconn, ob+"\r\n")
	wantReplyPrefix(t, readCodedReply(t, tr, 235, "AUTH OAUTHBEARER valid"), "2.7.0 ", "235 code")

	// Failed token must emit 334 base64 JSON, read dummy AQ==, then reply 535 5.7.8
	badOB := b64SMTP("n,a=alice@oauth.test,\x01auth=Bearer wrong-tok\x01\x01")
	send(t, tconn, "AUTH OAUTHBEARER "+badOB+"\r\n")
	chalB64 := readCodedReply(t, tr, 334, "AUTH OAUTHBEARER error challenge")
	rawJSON, err := base64.StdEncoding.DecodeString(strings.TrimSpace(chalB64))
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	var obj map[string]string
	if err := json.Unmarshal(rawJSON, &obj); err != nil || obj["status"] != "invalid_token" {
		t.Fatalf("unexpected error JSON: %s (%v)", rawJSON, err)
	}
	send(t, tconn, "AQ==\r\n")
	wantReplyPrefix(t, readCodedReply(t, tr, 535, "AUTH OAUTHBEARER failed"), "5.7.8 ", "535 code")
}
