package imap

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/tlstest"
)

type oauthTestDir struct {
	maildirs map[string]string
	privs    map[string]directory.ServicePrivileges
	tokens   map[string]string
	reqScope string
}

func (d *oauthTestDir) Authenticate(_, _ string) (string, bool) { return "", false }

func (d *oauthTestDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	p, ok := d.privs[strings.ToLower(user)]
	return p, ok
}

func (d *oauthTestDir) OAuthAvailable() bool { return true }

func (d *oauthTestDir) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (d *oauthTestDir) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if d.reqScope != "" && scope != d.reqScope {
		return "", "", false
	}
	email, ok := d.tokens[token]
	if !ok {
		return "", "", false
	}
	if expectedUser != "" && !strings.EqualFold(expectedUser, email) {
		return "", "", false
	}
	mbox, has := d.maildirs[email]
	return mbox, email, has
}

func startOAuthIMAPServer(t *testing.T, allowIMAP bool) *testClient {
	t.Helper()
	mbox := seededMailbox(t)
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	dir := &oauthTestDir{
		maildirs: map[string]string{"alice@oauth.test": mbox},
		privs:    map[string]directory.ServicePrivileges{"alice@oauth.test": {POP3IMAP: allowIMAP}},
		tokens:   map[string]string{"tok-valid": "alice@oauth.test"},
		reqScope: "imap",
	}
	c := dialServer(t, &Server{Auth: dir, Hostname: "mail.oauth.test", TLSConfig: tlsCfg})
	c.mustOK("s1", "STARTTLS")
	tc := tls.Client(c.conn, &tls.Config{RootCAs: certPool(t, certPath), ServerName: "127.0.0.1"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, tc) })
	c.conn = tc
	c.br = bufio.NewReader(tc)
	return c
}

func b64IMAP(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func readTaggedIMAPReply(t *testing.T, br *bufio.Reader, tag string) cmdReply {
	t.Helper()
	var untagged []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read IMAP reply: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, tag+" ") {
			parts := strings.SplitN(line, " ", 3)
			status := ""
			if len(parts) >= 2 {
				status = parts[1]
			}
			return cmdReply{untagged: untagged, status: status, tagged: line}
		}
		untagged = append(untagged, line)
	}
}

func TestIMAPOAuthCapabilitiesAndPlaintextRefusal(t *testing.T) {
	mbox := seededMailbox(t)
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	dir := &oauthTestDir{maildirs: map[string]string{"alice@oauth.test": mbox}, privs: map[string]directory.ServicePrivileges{"alice@oauth.test": {POP3IMAP: true}}}
	c := dialServer(t, &Server{Auth: dir, Hostname: "mail.oauth.test", TLSConfig: tlsCfg})
	capPre := c.mustOK("c1", "CAPABILITY")
	if !containsSub(capPre, "SASL-IR") || containsSub(capPre, "AUTH=OAUTHBEARER") {
		t.Fatalf("unexpected pre-TLS capabilities: %v", capPre)
	}
	ir := b64IMAP("user=alice@oauth.test\x01auth=Bearer tok-valid\x01\x01")
	if r := c.do("a0", "AUTHENTICATE XOAUTH2 "+ir); r.status != "NO" {
		t.Fatalf("plaintext XOAUTH2 = %s, want NO", r.status)
	}
}

func TestIMAPOAuthSuccessInlineAndContinuation(t *testing.T) {
	c1 := startOAuthIMAPServer(t, true)
	capPost := c1.mustOK("c1", "CAPABILITY")
	if !containsSub(capPost, "AUTH=OAUTHBEARER") || !containsSub(capPost, "AUTH=XOAUTH2") {
		t.Fatalf("missing OAuth capabilities after STARTTLS: %v", capPost)
	}
	xo := b64IMAP("user=alice@oauth.test\x01auth=Bearer tok-valid\x01\x01")
	c1.mustOK("a1", "AUTHENTICATE XOAUTH2 "+xo)
	c1.mustOK("s1", "SELECT INBOX")

	c2 := startOAuthIMAPServer(t, true)
	ob := b64IMAP("n,a=alice@oauth.test,\x01host=mail.oauth.test\x01port=993\x01auth=Bearer tok-valid\x01\x01")
	mustSend(t, c2.conn, "a2 AUTHENTICATE OAUTHBEARER\r\n")
	if line, err := c2.br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "+ ") {
		t.Fatalf("expected + continuation, got %q (%v)", line, err)
	}
	mustSend(t, c2.conn, "%s\r\n", ob)
	if r := readTaggedIMAPReply(t, c2.br, "a2"); r.status != "OK" {
		t.Fatalf("continuation OAUTHBEARER = %+v, want OK", r)
	}
}

func TestIMAPOAuthErrorChallengeAndPrivilegeDenied(t *testing.T) {
	c := startOAuthIMAPServer(t, true)
	badOB := b64IMAP("n,a=alice@oauth.test,\x01auth=Bearer tok-bad\x01\x01")
	mustSend(t, c.conn, "a1 AUTHENTICATE OAUTHBEARER %s\r\n", badOB)
	chalLine, err := c.br.ReadString('\n')
	if err != nil || !strings.HasPrefix(chalLine, "+ ") {
		t.Fatalf("expected JSON challenge continuation, got %q (%v)", chalLine, err)
	}
	rawJSON, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(chalLine, "+ ")))
	if decErr != nil {
		t.Fatalf("decode challenge: %v", decErr)
	}
	var obj map[string]string
	if err := json.Unmarshal(rawJSON, &obj); err != nil || obj["status"] != "invalid_token" {
		t.Fatalf("unexpected RFC 7628 error JSON: %s (%v)", rawJSON, err)
	}
	mustSend(t, c.conn, "AQ==\r\n")
	if res := readTaggedIMAPReply(t, c.br, "a1"); res.status != "NO" {
		t.Fatalf("post-dummy reply = %+v, want NO", res)
	}

	cDenied := startOAuthIMAPServer(t, false)
	xo := b64IMAP("user=alice@oauth.test\x01auth=Bearer tok-valid\x01\x01")
	if res := cDenied.do("a3", "AUTHENTICATE XOAUTH2 "+xo); res.status != "NO" {
		t.Fatalf("disabled privilege XOAUTH2 = %+v, want NO", res)
	}
}
