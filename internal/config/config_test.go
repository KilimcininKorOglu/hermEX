package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadAndDerivations(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	doc := `{"database_dsn":"root:pw@tcp(db:3306)/email","data_dir":"/data/mb",
	         "hostname":"mail.test","smtp_addr":":25","pop3_addr":":110"}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseDSN == "" || c.Hostname != "mail.test" {
		t.Fatalf("loaded config = %+v", c)
	}
	// Maildir/homedir follow the {prefix}/{domain}/{localpart} rule.
	if got := c.MaildirFor("Alice@Example.com"); got != "/data/mb/user/example.com/alice" {
		t.Errorf("MaildirFor = %q", got)
	}
	if got := c.HomedirFor("Example.com"); got != "/data/mb/domain/example.com" {
		t.Errorf("HomedirFor = %q", got)
	}
	if got := c.ModerationPath(42); got != "/data/mb/moderation/42.eml" {
		t.Errorf("ModerationPath = %q", got)
	}
	if got := c.OABDir(); got != "/data/mb/oab" {
		t.Errorf("OABDir = %q", got)
	}
}

// TestEachDaemonGetsItsOwnHealthAddress loads the configuration of a single
// host, where every daemon shares one network namespace and so needs its own
// /healthz port. A daemon named in health_addrs listens there; a daemon left out
// keeps the shared health_addr, so a container configuration that sets only
// health_addr reads exactly as before. An unknown daemon name, or a lookup in a
// file without either field, never borrows another daemon's port.
func TestEachDaemonGetsItsOwnHealthAddress(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	doc := `{"database_dsn":"u:p@tcp(127.0.0.1:3306)/email","data_dir":"/srv/mail",
	         "health_addr":"127.0.0.1:8090",
	         "health_addrs":{"imap":"127.0.0.1:8091","mta":"127.0.0.1:8092"}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	for daemon, want := range map[string]string{
		"imap": "127.0.0.1:8091",
		"mta":  "127.0.0.1:8092",
		"pop3": "127.0.0.1:8090",
		"IMAP": "127.0.0.1:8090",
	} {
		if got := c.HealthAddrFor(daemon); got != want {
			t.Errorf("HealthAddrFor(%q) = %q, want %q", daemon, got, want)
		}
	}
	if got := (&Config{}).HealthAddrFor("imap"); got != "" {
		t.Errorf("HealthAddrFor with neither field set = %q, want the endpoint disabled", got)
	}
}

// TestMaildirForSplitsAtTheLastAt files an account whose quoted local part holds
// an '@' (RFC 5321 4.1.2) under the domain directory.ValidateAddress assigns it
// to, the one after the last '@', not under a directory named after the rest.
func TestMaildirForSplitsAtTheLastAt(t *testing.T) {
	c := &Config{DataDir: "/data/mb"}
	if got, want := c.MaildirFor("x@other.test@example.com"), "/data/mb/user/example.com/x@other.test"; got != want {
		t.Errorf("MaildirFor = %q, want %q", got, want)
	}
}

// TestMaildirForPartitions proves data_partitions spreads new mailboxes across
// roots by a stable hash: an empty pool leaves every mailbox under DataDir, while
// a configured pool places each user deterministically (same address, even
// across casing, always the same root, so a re-derivation never relocates a live
// mailbox), always inside the pool, keeping the {root}/user/{domain}/{local}
// shape, and actually using more than one partition.
func TestMaildirForPartitions(t *testing.T) {
	// Empty pool: byte-identical to the single-root rule.
	single := &Config{DataDir: "/data/mb"}
	if got := single.MaildirFor("alice@example.com"); got != "/data/mb/user/example.com/alice" {
		t.Errorf("empty-pool MaildirFor = %q, want the DataDir path", got)
	}

	pool := []string{"/p0", "/p1", "/p2"}
	c := &Config{DataDir: "/data/mb", DataPartitions: pool}

	// Stable across casing: the same user always lands on the same partition.
	if a, b := c.MaildirFor("alice@example.com"), c.MaildirFor("Alice@Example.com"); a != b {
		t.Errorf("MaildirFor not stable across casing: %q vs %q", a, b)
	}

	roots := map[string]bool{}
	for i := range 20 {
		addr := fmt.Sprintf("user%d@example.com", i)
		path := c.MaildirFor(addr)
		tail := fmt.Sprintf("/user/example.com/user%d", i)
		root, ok := strings.CutSuffix(path, tail)
		if !ok {
			t.Fatalf("MaildirFor(%q) = %q, want a {root}%s path", addr, path, tail)
		}
		if !slices.Contains(pool, root) {
			t.Errorf("MaildirFor(%q) root = %q, not in the pool %v", addr, root, pool)
		}
		roots[root] = true
	}
	// The whole point of a pool is to spread: a hash that parked everyone on one
	// partition would defeat it.
	if len(roots) < 2 {
		t.Errorf("partition hash used only %d root(s): %v, it does not spread", len(roots), roots)
	}
}

// TestLoadParsesDataPartitions proves the placement pool survives JSON
// unmarshalling so the daemons agree on where new mailboxes land.
func TestLoadParsesDataPartitions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	doc := `{"database_dsn":"d","data_dir":"/data","data_partitions":["/disk0","/disk1"]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DataPartitions) != 2 || c.DataPartitions[0] != "/disk0" || c.DataPartitions[1] != "/disk1" {
		t.Errorf("DataPartitions = %v, want the two configured roots", c.DataPartitions)
	}
}

func TestLoadRequiresDSNandDataDir(t *testing.T) {
	cases := []string{`{"data_dir":"/x"}`, `{"database_dsn":"d"}`}
	for _, doc := range cases {
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if err == nil {
			t.Errorf("Load(%s) should fail", doc)
		}
		if c != nil {
			t.Errorf("Load(%s) refused the file but returned a config %+v", doc, c)
		}
	}
}

// TestLoadParsesTLSFields proves the cert/key paths survive JSON unmarshalling so
// the daemons can find them.
func TestLoadParsesTLSFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	doc := `{"database_dsn":"d","data_dir":"/x","tls_cert":"/etc/c.pem","tls_key":"/etc/k.pem"}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.TLSCert != "/etc/c.pem" || c.TLSKey != "/etc/k.pem" {
		t.Errorf("TLS fields = %q / %q", c.TLSCert, c.TLSKey)
	}
}

// TestTLSConfigRequiresCert proves an unconfigured pair is an error, not a nil
// config the caller might mistake for plaintext.
func TestTLSConfigRequiresCert(t *testing.T) {
	for name, c := range map[string]*Config{"no cert/key": {}, "only cert": {TLSCert: "/c.pem"}} {
		cfg, err := c.TLSConfig()
		if err == nil {
			t.Errorf("TLSConfig with %s should error", name)
		}
		if cfg != nil {
			t.Errorf("TLSConfig with %s refused but returned a config a caller could serve", name)
		}
	}
}

// TestTLSConfigHandshake proves the builder yields a config a real client can
// complete a >= TLS 1.2 handshake against. It drives a live tls.NewListener fed
// by TLSConfig() and dials it trusting only the configured cert, this fails iff
// the builder is wrong (httptest.NewTLSServer would not, as it injects its own
// certificate and never touches TLSConfig).
func TestTLSConfigHandshake(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedCert(t, dir)
	c := &Config{TLSCert: certPath, TLSKey: keyPath}
	cfg, err := c.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	checkHardening(t, cfg)

	addr, server := serveTLS(t, cfg)
	client, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: certPool(t, certPath), ServerName: "localhost"})
	if err != nil {
		t.Fatalf("dial (trusting configured cert): %v", err)
	}
	cs := client.ConnectionState()
	if cs.Version < tls.VersionTLS13 {
		t.Errorf("negotiated version = %#x, want TLS 1.3 (%#x)", cs.Version, tls.VersionTLS13)
	}
	if cs.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated CurveID = %v (%d), want X25519MLKEM768 (%d)", cs.CurveID, cs.CurveID, tls.X25519MLKEM768)
	}
	if err := serverResult(t, server, "handshake"); err != nil {
		t.Errorf("server handshake: %v", err)
	}
	if err := serverResult(t, server, "close"); err != nil {
		t.Errorf("server close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Errorf("client close: %v", err)
	}
}

// checkHardening asserts the handshake settings both server builders share: a
// TLS 1.2 floor (RFC 8996), X25519MLKEM768 preferred before X25519 and P-256,
// and session resumption kept on.
func checkHardening(t *testing.T, cfg *tls.Config) {
	t.Helper()
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %#x, want TLS 1.2 (%#x)", cfg.MinVersion, tls.VersionTLS12)
	}
	wantCurves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	if !slices.Equal(cfg.CurvePreferences, wantCurves) {
		t.Errorf("CurvePreferences = %v, want %v", cfg.CurvePreferences, wantCurves)
	}
	if cfg.SessionTicketsDisabled {
		t.Error("SessionTicketsDisabled = true, want session resumption enabled")
	}
}

// TestTLSConfigRefusesALegacyClient dials with a client capped at TLS 1.1. RFC 8996
// deprecates TLS 1.0 and 1.1, so the handshake must fail rather than settle on a
// version the floor exists to exclude.
func TestTLSConfigRefusesALegacyClient(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t, t.TempDir())
	cfg, err := (&Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	addr, server := serveTLS(t, cfg)
	client, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs: certPool(t, certPath), ServerName: "localhost",
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11,
	})
	if err == nil {
		v := client.ConnectionState().Version
		if cerr := client.Close(); cerr != nil {
			t.Errorf("client close: %v", cerr)
		}
		t.Fatalf("a TLS 1.1 client completed a handshake at version %#x", v)
	}
	// The refusal is the server's: its own handshake must fail too, not only the
	// client's view of it.
	if err := serverResult(t, server, "handshake"); err == nil {
		t.Error("the server completed a handshake with a TLS 1.1 client")
	}
	if err := serverResult(t, server, "close"); err != nil {
		t.Errorf("server close: %v", err)
	}
}

// TestPartitionHashIsStandardFNV1a: the root a mailbox is placed under must not
// move between releases, so the placement hash is FNV-1a 32 exactly as the
// standard library computes it.
func TestPartitionHashIsStandardFNV1a(t *testing.T) {
	for _, addr := range []string{"", "alice@example.com", "x@other.test@example.com", "üser@exämple.test"} {
		ref := fnv.New32a()
		if n, err := ref.Write([]byte(addr)); err != nil || n != len(addr) {
			t.Fatalf("reference hash wrote %d of %d bytes: %v", n, len(addr), err)
		}
		if got, want := fnv1a32(addr), ref.Sum32(); got != want {
			t.Errorf("fnv1a32(%q) = %#x, want %#x", addr, got, want)
		}
	}
}

// serveTLS listens on a loopback port with the built config and drives the server
// side of one handshake. It returns the dial address and a channel that carries
// the server's handshake result, then the error of closing that connection.
func serveTLS(t *testing.T, cfg *tls.Config) (string, <-chan error) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln := tls.NewListener(rawLn, cfg)
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	})
	result := make(chan error, 2)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			result <- err
			return
		}
		result <- conn.(*tls.Conn).Handshake()
		result <- conn.Close()
	}()
	return ln.Addr().String(), result
}

// serverResult reads the next value serveTLS sent, bounded so a server that
// never finished fails the test instead of hanging it.
func serverResult(t *testing.T, result <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("server %s did not finish within 5s", what)
		return nil
	}
}

// certPool trusts exactly the configured certificate, so the handshake proves the
// builder served it rather than some other chain.
func certPool(t *testing.T, certPath string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("AppendCertsFromPEM: no cert added")
	}
	return pool
}

// writeSelfSignedCert generates an ECDSA P-256 self-signed certificate valid for
// localhost/127.0.0.1 and writes the PEM cert/key to dir, returning their paths.
func writeSelfSignedCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hermex.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// TestLoadRefusesPlaceholderSecrets proves an unedited copy of the example config
// fails to start rather than running on a secret published in this repository. A
// placeholder that merely looks obvious is worse than an empty one: it would sign
// session cookies and wrap stored private keys with a value anyone can read.
func TestLoadRefusesPlaceholderSecrets(t *testing.T) {
	for _, field := range []string{"webmail_secret", "admin_secret", "key_secret", "digest_secret", "notify_secret"} {
		doc := fmt.Sprintf(`{"database_dsn":"d","data_dir":"/x","%s":%q}`, field, PlaceholderSecret)
		p := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(p)
		if c != nil {
			t.Errorf("Load with %s left at the placeholder returned a config", field)
		}
		if err == nil {
			t.Errorf("Load with %s left at the placeholder succeeded", field)
			continue
		}
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error for %s = %v, want the field named", field, err)
		}
		if !strings.Contains(err.Error(), "openssl rand") {
			t.Errorf("error for %s = %v, want it to say how to generate one", field, err)
		}
	}
}

// TestLoadAcceptsRealSecrets is the negative control: a configured secret loads,
// and so does a config that sets none (the daemons that require one check for
// themselves, and the optional ones treat empty as disabled).
func TestLoadAcceptsRealSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	doc := `{"database_dsn":"d","data_dir":"/x","admin_secret":"7f3a9c1e5b8d2f460a1c","notify_secret":""}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load with a real secret: %v", err)
	}
	if c.AdminSecret != "7f3a9c1e5b8d2f460a1c" {
		t.Errorf("admin_secret = %q, want the configured value", c.AdminSecret)
	}
}

// TestExampleConfigIsRefused proves the shipped template itself does not load, so
// the convention the README states is enforced by the code rather than by trust.
func TestExampleConfigIsRefused(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "docker", "config.example.json"))
	if err == nil {
		t.Error("the example config loaded; an unedited copy must fail")
	}
	if c != nil {
		t.Error("the refused example config still returned a config")
	}
}

// TestWebmailConfigMapping proves that webmail fields map to Config.
func TestWebmailConfigMapping(t *testing.T) {
	p := filepath.Join(t.TempDir(), "webmail.json")
	doc := `{"database_dsn":"d","data_dir":"/x","webmail_addr":":8080","webmail_secret":"s2","webmail_dist":"/dist",
	          "health_addrs":{"webmail":"127.0.0.1:8704"}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load config: %v", err)
	}
	if c.WebmailSecret != "s2" || c.WebmailDist != "/dist" || c.WebmailAddr != ":8080" {
		t.Fatalf("mapping failed: %+v", c)
	}
	if got := c.HealthAddrFor("webmail"); got != "127.0.0.1:8704" {
		t.Fatalf("HealthAddrFor(webmail) = %q, want 127.0.0.1:8704", got)
	}
}

func TestConfigLogDSN(t *testing.T) {
	c := &Config{DatabaseDSN: "u:p@tcp(127.0.0.1:3306)/email"}
	if got := c.LogDSN(); got != c.DatabaseDSN {
		t.Fatalf("default LogDSN = %q, want %q", got, c.DatabaseDSN)
	}
	c.LogDatabaseDSN = "loguser:pw@tcp(127.0.0.1:3306)/hermex_logs"
	if got := c.LogDSN(); got != c.LogDatabaseDSN {
		t.Fatalf("override LogDSN = %q, want %q", got, c.LogDatabaseDSN)
	}
	for idx, off := range []string{"off", "NONE", " none "} {
		c.LogDatabaseDSN = off
		if got := c.LogDSN(); got != "" {
			t.Fatalf("case[%d] LogDSN(%q) = %q, want empty", idx, off, got)
		}
	}
	var nilCfg *Config
	if got := nilCfg.LogDSN(); got != "" {
		t.Fatalf("nil Config LogDSN = %q, want empty", got)
	}
}

func TestClusterNodeConfigValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "node.json")
	if err := os.WriteFile(p, []byte(`{"database_dsn":"d","data_dir":"/x","node_id":3,"internal_pod_addr":":8099","internal_pod_secret":"s","cluster_edge_only":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load node config: %v", err)
	}
	assertLoadedClusterNode(t, c)
	assertBadClusterConfigs(t)
}

func assertLoadedClusterNode(t *testing.T, c *Config) {
	t.Helper()
	if c.NodeIDValue() != 3 || c.InternalPodAddr != ":8099" {
		t.Fatalf("unexpected node/addr: %+v", c)
	}
	if string(c.InternalPodSecretBytes()) != "s" || !c.ClusterEdgeOnly {
		t.Fatalf("unexpected secret/edge: %+v", c)
	}
	if (*Config)(nil).NodeIDValue() != 0 || (*Config)(nil).InternalPodSecretBytes() != nil {
		t.Fatal("nil Config defaults unexpected")
	}
}

func assertBadClusterConfigs(t *testing.T) {
	t.Helper()
	for _, bad := range []string{
		`{"database_dsn":"d","data_dir":"/x","node_id":-1}`,
		`{"database_dsn":"d","data_dir":"/x","node_id":256}`,
		`{"database_dsn":"d","data_dir":"/x","internal_pod_secret":"REPLACE_WITH_A_LONG_RANDOM_STRING"}`,
		`{"database_dsn":"d","data_dir":"/x","cluster_edge_only":true}`,
	} {
		bp := filepath.Join(t.TempDir(), "bad.json")
		if err := os.WriteFile(bp, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bp); err == nil {
			t.Errorf("expected Load(%s) error, got nil", bad)
		}
	}
}

func TestProxyProtocolConfigValidation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pp.json")
	doc := `{"database_dsn":"d","data_dir":"/x","proxy_protocol_mode":"required","proxy_protocol_trusted_proxies":["127.0.0.1","10.0.0.0/8"]}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load proxy protocol config: %v", err)
	}
	pp, err := c.ProxyProtocolConfig()
	if err != nil || pp.Mode != "required" || len(pp.TrustedProxies) != 2 {
		t.Fatalf("ProxyProtocolConfig = (%+v, %v)", pp, err)
	}
	for _, bad := range []string{
		`{"database_dsn":"d","data_dir":"/x","proxy_protocol_mode":"bogus"}`,
		`{"database_dsn":"d","data_dir":"/x","proxy_protocol_mode":"optional","proxy_protocol_trusted_proxies":["not-cidr"]}`,
	} {
		bp := filepath.Join(t.TempDir(), "bad-pp.json")
		if err := os.WriteFile(bp, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(bp); err == nil {
			t.Errorf("expected Load(%s) error, got nil", bad)
		}
	}
}
