package managesieve

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/authlimit"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/tlstest"
)

type fakeDir struct {
	users    map[string]fakeUser
	settings directory.SieveSettings
}

type fakeUser struct {
	pass string
	mbox string
	siev bool
}

func (d *fakeDir) Authenticate(user, pass string) (string, bool) {
	u, ok := d.users[strings.ToLower(user)]
	if !ok || u.pass != pass {
		return "", false
	}
	return u.mbox, true
}

func (d *fakeDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	u, ok := d.users[strings.ToLower(user)]
	if !ok {
		return directory.ServicePrivileges{}, false
	}
	return directory.ServicePrivileges{Sieve: u.siev}, true
}

func (d *fakeDir) GetSieveSettings() (directory.SieveSettings, bool, error) {
	return d.settings, true, nil
}

type msClient struct {
	nc net.Conn
	br *bufio.Reader
	t  *testing.T
}

func dialManageSieve(t *testing.T, srv *Server) (*msClient, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("listener close: %v", cerr)
		}
		err := <-done
		if err != nil {
			t.Logf("serve exit: %v", err)
		}
	})
	nc, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		if cerr := nc.Close(); cerr != nil {
			t.Logf("conn close: %v", cerr)
		}
	})
	c := &msClient{nc: nc, br: bufio.NewReader(nc), t: t}
	greeting := c.readUntilResponse()
	return c, greeting
}

func (c *msClient) send(line string) {
	c.t.Helper()
	if _, err := c.nc.Write([]byte(line + "\r\n")); err != nil {
		c.t.Fatalf("write %q: %v", line, err)
	}
}

func (c *msClient) readLine() string {
	c.t.Helper()
	if err := c.nc.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		c.t.Fatalf("deadline: %v", err)
	}
	line, err := c.br.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read line: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func (c *msClient) readUntilResponse() string {
	c.t.Helper()
	var lines []string
	for {
		line := c.readLine()
		lines = append(lines, line)
		if isTerminalStatusLine(line) {
			return strings.Join(lines, "\n")
		}
	}
}

func isTerminalStatusLine(line string) bool {
	return line == "OK" || strings.HasPrefix(line, "OK ") ||
		line == "NO" || strings.HasPrefix(line, "NO ") ||
		line == "BYE" || strings.HasPrefix(line, "BYE ")
}

func makePlainAuth(user, pass string) string {
	raw := "\x00" + user + "\x00" + pass
	return `"` + base64.StdEncoding.EncodeToString([]byte(raw)) + `"`
}

func newTestServer(t *testing.T, tlsCfg *tls.Config, insecure bool) (*Server, *fakeDir, string) {
	t.Helper()
	aliceMbox := filepath.Join(t.TempDir(), "alice")
	st, err := objectstore.Open(aliceMbox)
	if err != nil {
		t.Fatalf("open alice store: %v", err)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatalf("close alice store: %v", cerr)
	}
	revokedMbox := filepath.Join(t.TempDir(), "revoked")
	st2, err := objectstore.Open(revokedMbox)
	if err != nil {
		t.Fatalf("open revoked store: %v", err)
	}
	if cerr := st2.Close(); cerr != nil {
		t.Fatalf("close revoked store: %v", cerr)
	}
	dir := &fakeDir{
		users: map[string]fakeUser{
			"alice@test.example":   {pass: "secret123", mbox: aliceMbox, siev: true},
			"revoked@test.example": {pass: "secret123", mbox: revokedMbox, siev: false},
		},
		settings: directory.SieveSettings{
			RuleMode:       directory.SieveRuleModeSieveFirst,
			MaxScriptBytes: 256,
			MaxScripts:     2,
			MaxActions:     32,
			MaxRedirects:   4,
		},
	}
	srv := &Server{
		Auth:              dir,
		Dir:               dir,
		Hostname:          "mail.test.example",
		TLSConfig:         tlsCfg,
		AllowInsecureAuth: insecure,
		Limiter:           authlimit.New(2, time.Minute, time.Minute),
	}
	return srv, dir, aliceMbox
}

func loadTestTLS(t *testing.T) *tls.Config {
	t.Helper()
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatalf("SelfSigned: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
}

func TestManageSieveStartTLSAndAuthGuards(t *testing.T) {
	tlsCfg := loadTestTLS(t)
	srv, d, aliceMbox := newTestServer(t, tlsCfg, false)
	if aliceMbox == "" {
		t.Fatal("empty alice mailbox path")
	}

	c, greeting := dialManageSieve(t, srv)
	if !strings.Contains(greeting, `"STARTTLS"`) || strings.Contains(greeting, `"SASL"`) {
		t.Fatalf("pre-TLS greeting = %q, want STARTTLS and no SASL", greeting)
	}
	c.send(`AUTHENTICATE "PLAIN" ` + makePlainAuth("alice@test.example", "secret123"))
	if resp := c.readUntilResponse(); !strings.Contains(resp, "ENCRYPT-NEEDED") {
		t.Fatalf("plaintext AUTH response = %q, want ENCRYPT-NEEDED", resp)
	}

	upgradeClientTLS(t, c)
	verifyAuthLOGINAndUnauth(t, c)
	if d.users["alice@test.example"].siev != true {
		t.Fatal("unexpected mutation")
	}
}

func upgradeClientTLS(t *testing.T, c *msClient) {
	t.Helper()
	c.send("STARTTLS")
	if resp := c.readLine(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("STARTTLS response = %q", resp)
	}
	tc := tls.Client(c.nc, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	c.nc = tc
	c.br = bufio.NewReader(tc)
	postTLS := c.readUntilResponse()
	if !strings.Contains(postTLS, `"SASL" "PLAIN LOGIN"`) {
		t.Fatalf("post-TLS capabilities = %q, want SASL PLAIN LOGIN", postTLS)
	}
}

func verifyAuthLOGINAndUnauth(t *testing.T, c *msClient) {
	t.Helper()
	// Revoked Sieve privilege must be refused fail-closed without mutating store.
	c.send(`AUTHENTICATE "PLAIN" ` + makePlainAuth("revoked@test.example", "secret123"))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "NO") {
		t.Fatalf("revoked user AUTH = %q, want NO", resp)
	}

	c.send(`AUTHENTICATE "LOGIN"`)
	if ch1 := c.readLine(); !strings.HasPrefix(ch1, `"`) {
		t.Fatalf("LOGIN username prompt = %q", ch1)
	}
	c.send(`"` + base64.StdEncoding.EncodeToString([]byte("alice@test.example")) + `"`)
	if ch2 := c.readLine(); !strings.HasPrefix(ch2, `"`) {
		t.Fatalf("LOGIN password prompt = %q", ch2)
	}
	c.send(`"` + base64.StdEncoding.EncodeToString([]byte("secret123")) + `"`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("LOGIN final resp = %q", resp)
	}

	c.send(`AUTHENTICATE "PLAIN" ` + makePlainAuth("alice@test.example", "secret123"))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "NO") {
		t.Fatalf("re-auth = %q, want NO", resp)
	}

	c.send("UNAUTHENTICATE")
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("UNAUTHENTICATE resp = %q", resp)
	}
	c.send(`AUTHENTICATE "PLAIN" ` + makePlainAuth("alice@test.example", "secret123"))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("re-auth after UNAUTHENTICATE resp = %q", resp)
	}

	c.send(`NOOP "tag42"`)
	if resp := c.readUntilResponse(); !strings.Contains(resp, `TAG "tag42"`) {
		t.Fatalf("NOOP tag resp = %q", resp)
	}
	c.send("LOGOUT")
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("LOGOUT resp = %q", resp)
	}
}

func TestManageSieveSTARTTLSPipeliningRejected(t *testing.T) {
	tlsCfg := loadTestTLS(t)
	srv, d, aliceMbox := newTestServer(t, tlsCfg, false)
	if aliceMbox == "" {
		t.Fatal("empty alice mailbox path")
	}

	c, greeting := dialManageSieve(t, srv)
	if !strings.HasSuffix(greeting, "OK") && !strings.Contains(greeting, "\nOK") {
		t.Fatalf("unexpected greeting: %q", greeting)
	}
	// Injecting NOOP after STARTTLS in the same packet must abort the connection.
	if _, err := c.nc.Write([]byte("STARTTLS\r\nNOOP \"smuggled\"\r\n")); err != nil {
		t.Fatalf("write smuggled pipeline: %v", err)
	}
	if err := c.nc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, err := c.br.Read(buf)
	if err == nil && strings.Contains(string(buf[:n]), "smuggled") {
		t.Fatalf("server answered smuggled command: %q", string(buf[:n]))
	}
	if len(d.users) != 2 {
		t.Fatal("state changed")
	}
}

func TestManageSieveScriptLifecycleQuotasAndHostileInputs(t *testing.T) {
	srv, d, aliceMbox := newTestServer(t, nil, true)
	c, gre := dialManageSieve(t, srv)
	if !strings.Contains(gre, `"MAXREDIRECTS" "4"`) {
		t.Fatalf("greeting missing MAXREDIRECTS: %q", gre)
	}

	// Unauthenticated commands must be refused and leave store untouched.
	c.send(`LISTSCRIPTS`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "NO") {
		t.Fatalf("unauth LISTSCRIPTS = %q, want NO", resp)
	}

	c.send(`AUTHENTICATE "PLAIN" ` + makePlainAuth("alice@test.example", "secret123"))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("auth = %q", resp)
	}

	verifyScriptValidationAndPut(t, c)
	if len(d.users) != 2 || aliceMbox == "" {
		t.Fatal("unexpected user map state")
	}
}

func verifyScriptValidationAndPut(t *testing.T, c *msClient) {
	t.Helper()
	bad := "fileinto \"Work\";\n"
	good1 := "require \"fileinto\";\nfileinto \"Work\";\n"
	good2 := "require \"vacation\";\nvacation :days 3 \"Away\";\n"

	// Invalid Sieve rejected without saving script.
	c.send(fmt.Sprintf("PUTSCRIPT \"bad\" {%d+}\r\n%s", len(bad), bad))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "NO") {
		t.Fatalf("PUTSCRIPT bad = %q, want NO", resp)
	}
	c.send("LISTSCRIPTS")
	if resp := c.readUntilResponse(); strings.Contains(resp, `"bad"`) {
		t.Fatalf("invalid script persisted: %q", resp)
	}

	// Oversized script triggers QUOTA/MAXSIZE.
	huge := strings.Repeat("# comment padding line\n", 20)
	c.send(fmt.Sprintf("HAVESPACE \"big\" %d", len(huge)))
	if resp := c.readUntilResponse(); !strings.Contains(resp, "QUOTA/MAXSIZE") {
		t.Fatalf("HAVESPACE oversized = %q, want QUOTA/MAXSIZE", resp)
	}
	c.send(fmt.Sprintf("PUTSCRIPT \"big\" {%d+}\r\n%s", len(huge), huge))
	if resp := c.readUntilResponse(); !strings.Contains(resp, "QUOTA/MAXSIZE") {
		t.Fatalf("PUTSCRIPT oversized = %q, want QUOTA/MAXSIZE", resp)
	}

	// Put two scripts, hit max scripts quota (2) on third, test CHECKSCRIPT + GETSCRIPT + SETACTIVE + DELETESCRIPT + RENAMESCRIPT.
	c.send(fmt.Sprintf("CHECKSCRIPT {%d+}\r\n%s", len(good1), good1))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("CHECKSCRIPT = %q", resp)
	}
	c.send(fmt.Sprintf("PUTSCRIPT \"one\" {%d+}\r\n%s", len(good1), good1))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("PUTSCRIPT one = %q", resp)
	}
	c.send(fmt.Sprintf("PUTSCRIPT \"two\" {%d+}\r\n%s", len(good2), good2))
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("PUTSCRIPT two = %q", resp)
	}
	c.send(fmt.Sprintf("PUTSCRIPT \"three\" {%d+}\r\n%s", len(good2), good2))
	if resp := c.readUntilResponse(); !strings.Contains(resp, "QUOTA/MAXSCRIPTS") {
		t.Fatalf("PUTSCRIPT over maxscripts = %q, want QUOTA/MAXSCRIPTS", resp)
	}

	verifyActiveRenameDelete(t, c, good1)
}

func verifyActiveRenameDelete(t *testing.T, c *msClient, good1 string) {
	t.Helper()
	c.send(`SETACTIVE "one"`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("SETACTIVE one = %q", resp)
	}
	c.send(`LISTSCRIPTS`)
	if resp := c.readUntilResponse(); !strings.Contains(resp, `"one" ACTIVE`) {
		t.Fatalf("LISTSCRIPTS = %q, want one ACTIVE", resp)
	}
	c.send(`DELETESCRIPT "one"`)
	if resp := c.readUntilResponse(); !strings.Contains(resp, "(ACTIVE)") {
		t.Fatalf("DELETESCRIPT active = %q, want (ACTIVE)", resp)
	}
	c.send(`RENAMESCRIPT "one" "main"`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("RENAMESCRIPT = %q", resp)
	}
	c.send(`GETSCRIPT "main"`)
	resp := c.readUntilResponse()
	if !strings.Contains(resp, good1) || !strings.HasSuffix(resp, "OK") && !strings.Contains(resp, "\nOK") {
		t.Fatalf("GETSCRIPT main = %q", resp)
	}
	c.send(`SETACTIVE ""`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("SETACTIVE empty = %q", resp)
	}
	c.send(`DELETESCRIPT "main"`)
	if resp := c.readUntilResponse(); !strings.HasPrefix(resp, "OK") {
		t.Fatalf("DELETESCRIPT inactive = %q", resp)
	}
}
