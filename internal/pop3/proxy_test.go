package pop3

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"net/textproto"
	"path/filepath"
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

type pop3ClusterStore struct {
	servers []directory.Server
	routes  map[string]struct {
		dir string
		hs  int
	}
	locked map[string]bool
}

func (s *pop3ClusterStore) IsMailboxLocked(addr string) (bool, error) {
	return s.locked[strings.ToLower(strings.TrimSpace(addr))], nil
}

func (s *pop3ClusterStore) ListServers() ([]directory.Server, error) {
	out := make([]directory.Server, len(s.servers))
	copy(out, s.servers)
	return out, nil
}

func (s *pop3ClusterStore) ResolveRoute(addr string) (string, int, bool) {
	r, ok := s.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

func seedPOP3Mailbox(t *testing.T, path string) {
	t.Helper()
	st, err := objectstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte("Subject: POP3ViaProxy\r\n\r\nproxied body\r\n"), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	mustClose(t, st)
}

func TestPOP3ProxyForwardsRemoteSessionsAndRejectsForgery(t *testing.T) {
	podSecret := []byte("pop3-cluster-secret")
	bobPath := filepath.Join(t.TempDir(), "bob-pop3")
	seedPOP3Mailbox(t, bobPath)

	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}

	store := &pop3ClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 1}},
	}
	pod1Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod1 := &Server{
		Auth:           pod1Auth,
		Cluster:        cluster.NewRouter(1, false, store, store, nil),
		InternalSecret: podSecret,
		Hostname:       "pod1.internal",
		TLSConfig:      tlsCfg,
	}
	pod1Ln := serveOn(t, pod1)
	store.servers = []directory.Server{{ID: 1, Name: "pod1", Hostname: "127.0.0.1", InternalPOP3Addr: pod1Ln.Addr().String(), Enabled: true}}

	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: filepath.Join(t.TempDir(), "absent")}}
	pod0 := &Server{
		Auth:           pod0Auth,
		Cluster:        cluster.NewRouter(0, false, store, store, nil),
		InternalSecret: podSecret,
		Hostname:       "mail.test",
	}
	pod0Ln := serveOn(t, pod0)

	assertPOP3ProxiedUserPassAndQuit(t, pod0Ln.Addr().String())
	assertPOP3ProxiedSASLPlain(t, pod0Ln.Addr().String())
	assertPOP3ProxyAuthRejected(t, pod1Ln.Addr().String())
}

func assertPOP3ProxiedUserPassAndQuit(t *testing.T, addr string) {
	t.Helper()
	conn, tp := dialTestPOP3(t, addr)
	defer mustClose(t, conn)
	sendPOP3(t, conn, "UTF8")
	wantReply(t, tp, "+OK")
	sendPOP3(t, conn, "USER bob@hermex.test")
	wantReply(t, tp, "+OK")
	sendPOP3(t, conn, "PASS secret")
	stat := wantReply(t, tp, "+OK")
	wantContains(t, stat, "1 messages", "USER/PASS login")
	sendPOP3(t, conn, "RETR 1")
	wantReply(t, tp, "+OK")
	lines, err := tp.ReadDotLines()
	if err != nil {
		t.Fatal(err)
	}
	wantContains(t, strings.Join(lines, "\n"), "POP3ViaProxy", "RETR body")
	sendPOP3(t, conn, "QUIT")
	wantReply(t, tp, "+OK")
}

func assertPOP3ProxiedSASLPlain(t *testing.T, addr string) {
	t.Helper()
	conn, tp := dialTestPOP3(t, addr)
	defer mustClose(t, conn)
	plain := base64.StdEncoding.EncodeToString([]byte("\x00bob@hermex.test\x00secret"))
	sendPOP3(t, conn, "AUTH PLAIN "+plain)
	wantContains(t, wantReply(t, tp, "+OK"), "1 messages", "AUTH PLAIN proxied login")
	sendPOP3(t, conn, "QUIT")
	wantReply(t, tp, "+OK")
}

func assertPOP3ProxyAuthRejected(t *testing.T, upAddr string) {
	t.Helper()
	conn, tp := dialTestPOP3(t, upAddr)
	defer mustClose(t, conn)
	sendPOP3(t, conn, "STLS")
	wantReply(t, tp, "+OK")
	tc, err := cluster.UpgradeUpstreamTLS(conn, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tp = textproto.NewReader(bufio.NewReader(tc))
	sendPOP3(t, tc, "AUTH "+cluster.ProxySASLMech+" aW52YWxpZA==")
	wantReply(t, tp, "-ERR")
}

func TestPOP3ProxyReturnsSysTempWhenTargetDown(t *testing.T) {
	bobPath := filepath.Join(t.TempDir(), "bob")
	seedPOP3Mailbox(t, bobPath)
	store := &pop3ClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalPOP3Addr: "127.0.0.1:1", Enabled: true}},
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 1}},
	}
	auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:           auth,
		Cluster:        cluster.NewRouter(0, true, store, store, nil),
		InternalSecret: []byte("pop3-cluster-secret"),
		Hostname:       "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, tp := dialTestPOP3(t, ln.Addr().String())
	defer mustClose(t, conn)
	sendPOP3(t, conn, "USER bob@hermex.test")
	wantReply(t, tp, "+OK")
	sendPOP3(t, conn, "PASS secret")
	reply := wantReply(t, tp, "-ERR")
	wantContains(t, reply, "[SYS/TEMP]", "target down error code")
}

func dialTestPOP3(t *testing.T, addr string) (net.Conn, *textproto.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tp := textproto.NewReader(bufio.NewReader(conn))
	wantReply(t, tp, "+OK")
	return conn, tp
}

func sendPOP3(t *testing.T, conn net.Conn, line string) {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "%s\r\n", line); err != nil {
		t.Fatalf("send %q: %v", line, err)
	}
}

func TestPOP3RejectsLockedMailboxMove(t *testing.T) {
	bobPath := filepath.Join(t.TempDir(), "bob")
	seedPOP3Mailbox(t, bobPath)
	store := &pop3ClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 0}},
		locked: map[string]bool{"bob@hermex.test": true},
	}
	auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:     auth,
		Cluster:  cluster.NewRouter(0, false, store, store, nil),
		Hostname: "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, tp := dialTestPOP3(t, ln.Addr().String())
	defer mustClose(t, conn)
	sendPOP3(t, conn, "USER bob@hermex.test")
	wantReply(t, tp, "+OK")
	sendPOP3(t, conn, "PASS secret")
	reply := wantReply(t, tp, "-ERR")
	wantContains(t, reply, "[SYS/TEMP]", "locked mailbox code")
	wantContains(t, reply, "move in progress", "locked mailbox detail")
}

func TestPOP3FailsFastWhenCircuitOpen(t *testing.T) {
	store := &pop3ClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalPOP3Addr: "127.0.0.1:1", Enabled: true}},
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
		Cluster:        router,
		InternalSecret: []byte("pop3-cb-secret"),
		Hostname:       "mail.test",
	}
	ln := serveOn(t, pod0)
	conn, tp := dialTestPOP3(t, ln.Addr().String())
	defer mustClose(t, conn)
	sendPOP3(t, conn, "USER bob@hermex.test")
	wantReply(t, tp, "+OK")
	sendPOP3(t, conn, "PASS secret")
	reply := wantReply(t, tp, "-ERR")
	wantContains(t, reply, "[SYS/TEMP]", "circuit open code")
}
