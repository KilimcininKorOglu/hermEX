package imap

import (
	"bufio"
	"compress/flate"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/tlstest"
)

type imapClusterStore struct {
	servers []directory.Server
	routes  map[string]struct {
		dir string
		hs  int
	}
	locked map[string]bool
}

func (s *imapClusterStore) IsMailboxLocked(addr string) (bool, error) {
	return s.locked[strings.ToLower(strings.TrimSpace(addr))], nil
}

func (s *imapClusterStore) ListServers() ([]directory.Server, error) {
	out := make([]directory.Server, len(s.servers))
	copy(out, s.servers)
	return out, nil
}

func (s *imapClusterStore) ResolveRoute(addr string) (string, int, bool) {
	r, ok := s.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

type compressConn struct {
	net.Conn
	fw *flate.Writer
	fr io.ReadCloser
}

func (cc *compressConn) Read(p []byte) (int, error) { return cc.fr.Read(p) }

func (cc *compressConn) Write(p []byte) (int, error) {
	n, err := cc.fw.Write(p)
	if err != nil {
		return n, err
	}
	return n, cc.fw.Flush()
}

func TestIMAPProxyForwardsRemoteMailboxWithStartTLSAndRejectsForgery(t *testing.T) {
	podSecret := []byte("imap-cluster-secret")
	bobPath := filepath.Join(t.TempDir(), "bob-pod1")
	seedOneMessage(t, bobPath)

	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	mustNoErr(t, "cert", err)
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	mustNoErr(t, "tls config", err)

	store := &imapClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{
			"bob@hermex.test": {dir: bobPath, hs: 1},
		},
	}
	pod1Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod1 := &Server{
		Auth:           pod1Auth,
		Accounts:       pod1Auth,
		Cluster:        cluster.NewRouter(1, false, store, store, nil),
		InternalSecret: podSecret,
		Hostname:       "pod1.internal",
		TLSConfig:      tlsCfg,
	}
	pod1Ln := serveOn(t, pod1)
	store.servers = []directory.Server{{ID: 1, Name: "pod1", Hostname: "127.0.0.1", InternalIMAPAddr: pod1Ln.Addr().String(), Enabled: true}}

	// Front-door node 0 has NO bob@hermex.test mailbox on local disk.
	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: filepath.Join(t.TempDir(), "absent-on-pod0")}}
	pod0 := &Server{
		Auth:           pod0Auth,
		Accounts:       pod0Auth,
		Cluster:        cluster.NewRouter(0, false, store, store, nil),
		InternalSecret: podSecret,
		Hostname:       "mail.test",
	}
	pod0Ln := serveOn(t, pod0)

	assertIMAPProxiedSession(t, pod0Ln.Addr().String())
	assertIMAPProxyAuthRejected(t, pod1Ln.Addr().String(), podSecret, tlsCfg != nil)
}

func assertIMAPProxiedSession(t *testing.T, frontAddr string) {
	t.Helper()
	conn, err := net.Dial("tcp", frontAddr)
	mustNoErr(t, "dial front imap", err)
	t.Cleanup(func() { mustClose(t, conn) })

	c := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	c.expectUntagged("OK", "greeting")
	c.mustOK("a1", "COMPRESS DEFLATE")
	enableIMAPCompression(t, c, conn)

	c.mustOK("a2", "LOGIN bob@hermex.test secret")
	assertProxiedMailboxOps(t, c)
	c.mustOK("a7", "LOGOUT")
}

func assertProxiedMailboxOps(t *testing.T, c *testClient) {
	t.Helper()
	sel := c.do("a3", "SELECT INBOX")
	if sel.status != "OK" || !strings.Contains(strings.Join(sel.untagged, "\n"), "1 EXISTS") {
		t.Fatalf("SELECT INBOX via proxy = %+v, want 1 EXISTS", sel)
	}
	fetched := c.do("a4", "FETCH 1 (BODY[])")
	if fetched.status != "OK" || !strings.Contains(strings.Join(fetched.untagged, "\n"), "Subject:") {
		t.Fatalf("FETCH via proxy missing Subject: %+v", fetched)
	}
	msg := "From: bob@hermex.test\r\nSubject: AppendedViaProxy\r\n\r\nhello proxy\r\n"
	c.mustOK("a5", "APPEND INBOX {"+strconv.Itoa(len(msg))+"+}\r\n"+msg)
	sel2 := c.do("a6", "SELECT INBOX")
	if sel2.status != "OK" || !strings.Contains(strings.Join(sel2.untagged, "\n"), "2 EXISTS") {
		t.Fatalf("SELECT after APPEND via proxy = %+v, want 2 EXISTS", sel2)
	}
}

func enableIMAPCompression(t *testing.T, c *testClient, conn net.Conn) {
	t.Helper()
	fw, err := flate.NewWriter(conn, flate.DefaultCompression)
	mustNoErr(t, "flate writer", err)
	fr := flate.NewReader(c.br)
	cc := &compressConn{Conn: conn, fw: fw, fr: fr}
	c.conn = cc
	c.br = bufio.NewReader(cc)
}

func assertIMAPProxyAuthRejected(t *testing.T, upAddr string, secret []byte, useTLS bool) {
	t.Helper()
	conn, err := net.Dial("tcp", upAddr)
	mustNoErr(t, "dial upstream imap", err)
	t.Cleanup(func() { mustClose(t, conn) })

	c := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	c.expectUntagged("OK", "greeting")
	if useTLS {
		c.mustOK("t1", "STARTTLS")
		tlsConn, err := cluster.UpgradeUpstreamTLS(conn, "127.0.0.1")
		mustNoErr(t, "upgrade upstream tls", err)
		c.conn = tlsConn
		c.br = bufio.NewReader(tlsConn)
	}
	if res := c.do("f1", "AUTHENTICATE "+cluster.ProxySASLMech+" aW52YWxpZA=="); res.status != "NO" {
		t.Fatalf("forged X-HERMEX-PROXY allowed: %+v", res)
	}
	expired, err := cluster.EncodeProxySASL(secret, "bob@hermex.test", "1.2.3.4", 0, time.Now().Add(-5*time.Minute))
	mustNoErr(t, "encode expired", err)
	if res2 := c.do("f2", "AUTHENTICATE "+cluster.ProxySASLMech+" "+expired); res2.status != "NO" {
		t.Fatalf("expired X-HERMEX-PROXY allowed: %+v", res2)
	}
}

func TestIMAPProxyUnavailableWhenTargetDown(t *testing.T) {
	podSecret := []byte("imap-cluster-secret")
	bobPath := filepath.Join(t.TempDir(), "bob")
	st, err := objectstore.Open(bobPath)
	mustNoErr(t, "open store", err)
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: x\r\n\r\ny\r\n"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)

	store := &imapClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalIMAPAddr: "127.0.0.1:1", Enabled: true}},
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 1}},
	}
	auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:           auth,
		Accounts:       auth,
		Cluster:        cluster.NewRouter(0, true, store, store, nil),
		InternalSecret: podSecret,
		Hostname:       "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, err := net.Dial("tcp", ln.Addr().String())
	mustNoErr(t, "dial", err)
	defer mustClose(t, conn)

	c := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	c.expectUntagged("OK", "greeting")
	resp := c.do("a1", "LOGIN bob@hermex.test secret")
	if resp.status != "NO" || !strings.Contains(resp.tagged, "UNAVAILABLE") {
		t.Fatalf("unreachable target = %+v, want NO [UNAVAILABLE]", resp)
	}
}

func TestIMAPRejectsLockedMailboxMove(t *testing.T) {
	bobPath := filepath.Join(t.TempDir(), "bob")
	seedOneMessage(t, bobPath)
	store := &imapClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 0}},
		locked: map[string]bool{"bob@hermex.test": true},
	}
	auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:     auth,
		Accounts: auth,
		Cluster:  cluster.NewRouter(0, false, store, store, nil),
		Hostname: "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, err := net.Dial("tcp", ln.Addr().String())
	mustNoErr(t, "dial", err)
	defer mustClose(t, conn)
	c := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	c.expectUntagged("OK", "greeting")
	resp := c.do("a1", "LOGIN bob@hermex.test secret")
	if resp.status != "NO" || !strings.Contains(resp.tagged, "UNAVAILABLE") || !strings.Contains(resp.tagged, "move in progress") {
		t.Fatalf("locked mailbox = %+v, want NO [UNAVAILABLE] move in progress", resp)
	}
}

func TestIMAPFailsFastWhenCircuitOpen(t *testing.T) {
	store := &imapClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalIMAPAddr: "127.0.0.1:1", Enabled: true}},
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: "/nonexistent/bob", hs: 1}},
	}
	router := cluster.NewRouter(0, false, store, store, nil)
	for i := 0; i < 3; i++ {
		router.RecordNodeFailure(1, "down")
	}
	auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: "/nonexistent/bob"}}
	pod0 := &Server{
		Auth:           auth,
		Accounts:       auth,
		Cluster:        router,
		InternalSecret: []byte("imap-cb-secret"),
		Hostname:       "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, err := net.Dial("tcp", ln.Addr().String())
	mustNoErr(t, "dial", err)
	defer mustClose(t, conn)
	c := &testClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	c.expectUntagged("OK", "greeting")
	resp := c.do("a1", "LOGIN bob@hermex.test secret")
	if resp.status != "NO" || !strings.Contains(resp.tagged, "UNAVAILABLE") {
		t.Fatalf("circuit open LOGIN = %+v, want NO [UNAVAILABLE]", resp)
	}
}
