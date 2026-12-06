package pop3

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/textproto"
	"path/filepath"
	"strings"
	"testing"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/tlstest"
)

type oauthPOP3Dir struct {
	mbox   string
	priv   bool
	tokens map[string]string
}

func (d *oauthPOP3Dir) Authenticate(_, _ string) (string, bool) { return "", false }

func (d *oauthPOP3Dir) Privileges(user string) (directory.ServicePrivileges, bool) {
	if !strings.EqualFold(user, "alice@oauth.test") {
		return directory.ServicePrivileges{}, false
	}
	return directory.ServicePrivileges{POP3IMAP: d.priv}, true
}

func (d *oauthPOP3Dir) OAuthAvailable() bool { return true }

func (d *oauthPOP3Dir) OAuthDomainStatus(string) (bool, bool) { return true, false }

func (d *oauthPOP3Dir) AuthenticateBearer(_ context.Context, expectedUser, scope, token string) (string, string, bool) {
	if scope != "pop3" {
		return "", "", false
	}
	email, ok := d.tokens[token]
	if !ok || (expectedUser != "" && !strings.EqualFold(expectedUser, email)) {
		return "", "", false
	}
	return d.mbox, email, true
}

func newOAuthPOP3TLSConfig(t *testing.T) (*tls.Config, string) {
	t.Helper()
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	return tlsCfg, certPath
}

func dialOAuthPOP3TLS(t *testing.T, allowPOP3 bool) (*textproto.Reader, func(string, ...any)) {
	t.Helper()
	mbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(mbox)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	tlsCfg, certPath := newOAuthPOP3TLSConfig(t)
	dir := &oauthPOP3Dir{mbox: mbox, priv: allowPOP3, tokens: map[string]string{"tok-pop3": "alice@oauth.test"}}
	ln := serveOn(t, &Server{Auth: dir, Hostname: "mail.oauth.test", TLSConfig: tlsCfg})
	return upgradePOP3ClientTLS(t, ln.Addr().String(), certPath)
}

func upgradePOP3ClientTLS(t *testing.T, addr, certPath string) (*textproto.Reader, func(string, ...any)) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tp := textproto.NewReader(bufio.NewReader(conn))
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("greeting = %q", l)
	}
	mustSend(t, conn, "STLS\r\n")
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("STLS = %q", l)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: certPool(t, certPath), ServerName: "127.0.0.1"})
	if err := tc.Handshake(); err != nil {
		mustClose(t, conn)
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, tc) })
	tReader := textproto.NewReader(bufio.NewReader(tc))
	return tReader, func(f string, args ...any) { mustSend(t, tc, f+"\r\n", args...) }
}

func TestPOP3OAuthCapaAndAuthSuccess(t *testing.T) {
	tp, send := dialOAuthPOP3TLS(t, true)
	send("CAPA")
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("CAPA = %q", l)
	}
	capa, err := tp.ReadDotLines()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(capa, "\n"), "SASL PLAIN LOGIN OAUTHBEARER XOAUTH2") {
		t.Fatalf("missing OAuth2 mechanisms in CAPA: %v", capa)
	}
	xo := b64("user=alice@oauth.test\x01auth=Bearer tok-pop3\x01\x01")
	send("AUTH XOAUTH2 %s", xo)
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("AUTH XOAUTH2 = %q", l)
	}
}

func TestPOP3OAuthContinuation(t *testing.T) {
	tp, send := dialOAuthPOP3TLS(t, true)
	ob := b64("n,a=alice@oauth.test,\x01host=mail.oauth.test\x01port=995\x01auth=Bearer tok-pop3\x01\x01")
	send("AUTH OAUTHBEARER")
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+ ") {
		t.Fatalf("expected + continuation, got %q", l)
	}
	send("%s", ob)
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "+OK") {
		t.Fatalf("AUTH OAUTHBEARER continuation = %q", l)
	}
}

func TestPOP3OAuthErrorChallenge(t *testing.T) {
	tp, send := dialOAuthPOP3TLS(t, true)
	badOB := b64("n,a=alice@oauth.test,\x01auth=Bearer bad-token\x01\x01")
	send("AUTH OAUTHBEARER %s", badOB)
	chal := mustReadLine(t, tp)
	if !strings.HasPrefix(chal, "+ ") {
		t.Fatalf("expected + json challenge, got %q", chal)
	}
	raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(chal, "+ ")))
	if decErr != nil {
		t.Fatalf("decode challenge: %v", decErr)
	}
	var obj map[string]string
	if err := json.Unmarshal(raw, &obj); err != nil || obj["status"] != "invalid_token" {
		t.Fatalf("unexpected error JSON: %s (%v)", raw, err)
	}
	send("AQ==")
	if l := mustReadLine(t, tp); !strings.HasPrefix(l, "-ERR [AUTH]") {
		t.Fatalf("expected -ERR [AUTH], got %q", l)
	}
}
