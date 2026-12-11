package managesieve

import (
	"bufio"
	"encoding/base64"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/tlstest"
)

type sieveClusterStore struct {
	servers []directory.Server
	routes  map[string]struct {
		dir string
		hs  int
	}
	locked map[string]bool
}

func (s *sieveClusterStore) IsMailboxLocked(addr string) (bool, error) {
	return s.locked[strings.ToLower(strings.TrimSpace(addr))], nil
}

func (s *sieveClusterStore) ListServers() ([]directory.Server, error) {
	out := make([]directory.Server, len(s.servers))
	copy(out, s.servers)
	return out, nil
}

func (s *sieveClusterStore) ResolveRoute(addr string) (string, int, bool) {
	r, ok := s.routes[strings.ToLower(addr)]
	return r.dir, r.hs, ok
}

func startSieveListen(t *testing.T, srv *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("close listener: %v", cerr)
		}
		if sErr := <-done; sErr != nil {
			t.Logf("serve exit: %v", sErr)
		}
	})
	return ln.Addr().String()
}

func TestManageSieveProxyForwardsScriptsWithStartTLSAndRejectsForgery(t *testing.T) {
	podSecret := []byte("sieve-cluster-secret")
	bobPath := filepath.Join(t.TempDir(), "bob-sieve")
	st, err := objectstore.Open(bobPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}

	store := &sieveClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 1}},
	}
	pod1Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod1 := &Server{
		Auth:              pod1Auth,
		Cluster:           cluster.NewRouter(1, false, store, store, nil),
		InternalSecret:    podSecret,
		Hostname:          "pod1.internal",
		TLSConfig:         tlsCfg,
		AllowInsecureAuth: true,
	}
	upAddr := startSieveListen(t, pod1)
	store.servers = []directory.Server{{ID: 1, Name: "pod1", Hostname: "127.0.0.1", InternalSieveAddr: upAddr, Enabled: true}}

	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: filepath.Join(t.TempDir(), "absent")}}
	pod0 := &Server{
		Auth:              pod0Auth,
		Cluster:           cluster.NewRouter(0, false, store, store, nil),
		InternalSecret:    podSecret,
		Hostname:          "mail.test",
		AllowInsecureAuth: true,
	}
	assertProxiedSieveSession(t, pod0)
	assertForgedSieveProxyRejected(t, upAddr, podSecret)
}

func assertProxiedSieveSession(t *testing.T, pod0 *Server) {
	t.Helper()
	c, greeting := dialManageSieve(t, pod0)
	if greeting == "" {
		t.Fatal("empty managesieve greeting")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("\x00bob@hermex.test\x00secret"))
	c.send(`AUTHENTICATE "PLAIN" "` + b64 + `"`)
	resp := c.readUntilResponse()
	if !strings.HasPrefix(resp, "OK") {
		t.Fatalf("proxied AUTHENTICATE = %q, want OK", resp)
	}
	c.send("PUTSCRIPT \"main\" {5+}\r\nkeep;")
	if putResp := c.readUntilResponse(); !strings.HasPrefix(putResp, "OK") {
		t.Fatalf("PUTSCRIPT via proxy = %q", putResp)
	}
	c.send(`SETACTIVE "main"`)
	if actResp := c.readUntilResponse(); !strings.HasPrefix(actResp, "OK") {
		t.Fatalf("SETACTIVE via proxy = %q", actResp)
	}
	c.send(`GETSCRIPT "main"`)
	getResp := c.readUntilResponse()
	if !strings.Contains(getResp, "keep;") || !strings.Contains(getResp, "OK") {
		t.Fatalf("GETSCRIPT via proxy = %q, want keep; + OK", getResp)
	}
	c.send("LOGOUT")
	if outResp := c.readUntilResponse(); !strings.HasPrefix(outResp, "OK") {
		t.Fatalf("LOGOUT = %q", outResp)
	}
}

func assertForgedSieveProxyRejected(t *testing.T, upAddr string, secret []byte) {
	t.Helper()
	nc, err := net.DialTimeout("tcp", upAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := nc.Close(); cerr != nil {
			t.Logf("close forged sieve conn: %v", cerr)
		}
	}()
	c := &msClient{nc: nc, br: bufio.NewReader(nc), t: t}
	c.readUntilResponse()
	c.send("STARTTLS")
	c.readUntilResponse()
	tc, err := cluster.UpgradeUpstreamTLS(nc, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	c.nc = tc
	c.br = bufio.NewReader(tc)
	c.readUntilResponse()

	c.send(`AUTHENTICATE "` + cluster.ProxySASLMech + `" "aW52YWxpZA=="`)
	if r := c.readUntilResponse(); !strings.HasPrefix(r, "NO") {
		t.Fatalf("forged X-HERMEX-PROXY = %q, want NO", r)
	}
	expired, err := cluster.EncodeProxySASL(secret, "bob@hermex.test", "1.2.3.4", 0, time.Now().Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	c.send(`AUTHENTICATE "` + cluster.ProxySASLMech + `" "` + expired + `"`)
	if r := c.readUntilResponse(); !strings.HasPrefix(r, "NO") {
		t.Fatalf("expired X-HERMEX-PROXY = %q, want NO", r)
	}
}

func TestManageSieveProxyFailsClosedWhenTargetDown(t *testing.T) {
	bobPath := filepath.Join(t.TempDir(), "bob")
	store := &sieveClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalSieveAddr: "127.0.0.1:1", Enabled: true}},
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 1}},
	}
	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:              pod0Auth,
		Cluster:           cluster.NewRouter(0, true, store, store, nil),
		InternalSecret:    []byte("sieve-cluster-secret"),
		Hostname:          "mail.test",
		AllowInsecureAuth: true,
	}
	c, greeting := dialManageSieve(t, pod0)
	if greeting == "" {
		t.Fatal("empty managesieve greeting")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("\x00bob@hermex.test\x00secret"))
	c.send(`AUTHENTICATE "PLAIN" "` + b64 + `"`)
	resp := c.readUntilResponse()
	if !strings.HasPrefix(resp, "NO") {
		t.Fatalf("target down AUTHENTICATE = %q, want NO", resp)
	}
}

func TestManageSieveRejectsLockedMailboxMove(t *testing.T) {
	bobPath := filepath.Join(t.TempDir(), "bob")
	st, err := objectstore.Open(bobPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	store := &sieveClusterStore{
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: bobPath, hs: 0}},
		locked: map[string]bool{"bob@hermex.test": true},
	}
	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: bobPath}}
	pod0 := &Server{
		Auth:              pod0Auth,
		Cluster:           cluster.NewRouter(0, false, store, store, nil),
		Hostname:          "mail.test",
		AllowInsecureAuth: true,
	}
	c, _ := dialManageSieve(t, pod0)
	b64 := base64.StdEncoding.EncodeToString([]byte("\x00bob@hermex.test\x00secret"))
	c.send(`AUTHENTICATE "PLAIN" "` + b64 + `"`)
	resp := c.readUntilResponse()
	if !strings.HasPrefix(resp, "NO") || !strings.Contains(resp, "move in progress") {
		t.Fatalf("locked AUTHENTICATE = %q, want NO move in progress", resp)
	}
}

func TestManageSieveFailsFastWhenCircuitOpen(t *testing.T) {
	store := &sieveClusterStore{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalSieveAddr: "127.0.0.1:1", Enabled: true}},
		routes: map[string]struct {
			dir string
			hs  int
		}{"bob@hermex.test": {dir: "/nonexistent/bob", hs: 1}},
	}
	router := cluster.NewRouter(0, false, store, store, nil)
	for i := 0; i < 3; i++ {
		router.RecordNodeFailure(1, "down")
	}
	pod0Auth := directory.StaticAccounts{"bob@hermex.test": {Password: "secret", MailboxPath: "/nonexistent/bob"}}
	pod0 := &Server{
		Auth:              pod0Auth,
		Cluster:           router,
		InternalSecret:    []byte("sieve-cb-secret"),
		Hostname:          "mail.test",
		AllowInsecureAuth: true,
	}
	c, banner := dialManageSieve(t, pod0)
	if banner == "" {
		t.Fatal("empty banner")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("\x00bob@hermex.test\x00secret"))
	c.send(`AUTHENTICATE "PLAIN" "` + b64 + `"`)
	resp := c.readUntilResponse()
	if !strings.HasPrefix(resp, "NO") || !strings.Contains(resp, "TRYLATER") {
		t.Fatalf("circuit open AUTHENTICATE = %q, want NO (TRYLATER)", resp)
	}
}
