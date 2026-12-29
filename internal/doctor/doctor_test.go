package doctor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
)

type fakeDoctorDir struct {
	domains []directory.DomainInfo
	certs   []directory.TLSCertInfo
	targets []directory.HealthTarget
	servers []directory.Server
}

func (f fakeDoctorDir) ListDomains() ([]directory.DomainInfo, error) { return f.domains, nil }
func (f fakeDoctorDir) ListTLSCerts() ([]directory.TLSCertInfo, error) {
	return f.certs, nil
}
func (f fakeDoctorDir) ListHealthTargets() ([]directory.HealthTarget, error) {
	return f.targets, nil
}
func (f fakeDoctorDir) ListServers() ([]directory.Server, error) { return f.servers, nil }

func TestCheckConfigFilePermissionsAndSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"admin_secret":"top-secret-value"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	bad := checkConfigFileMode(cfgPath)
	if bad.Status != StatusFail {
		t.Fatalf("mode 0644 status = %s, want fail", bad.Status)
	}
	if err := os.Chmod(cfgPath, 0o640); err != nil {
		t.Fatal(err)
	}
	ok := checkConfigFileMode(cfgPath)
	if ok.Status != StatusPass {
		t.Fatalf("mode 0640 status = %s, want pass", ok.Status)
	}
	sec := checkConfigSecrets(Deps{Cfg: &config.Config{AdminSecret: "top-secret-value"}})
	if sec.Status != StatusWarn || strings.Contains(sec.Detail, "top-secret-value") {
		t.Fatalf("secrets check = %+v", sec)
	}
	edge := checkConfigSecrets(Deps{Cfg: &config.Config{ClusterEdgeOnly: true}})
	if edge.Status != StatusFail {
		t.Fatalf("edge without internal_pod_secret = %s, want fail", edge.Status)
	}
}

func TestCheckDiskSpace(t *testing.T) {
	dir := t.TempDir()
	checks := checkDiskSpace(Deps{Cfg: &config.Config{DataDir: dir, DataPartitions: []string{dir}}})
	if len(checks) == 0 {
		t.Fatal("expected disk checks")
	}
	for i := range checks {
		if checks[i].Status == StatusFail {
			t.Fatalf("unexpected disk fail: %+v", checks[i])
		}
	}
	missing := checkOneDiskPath(filepath.Join(dir, "does-not-exist"))
	if len(missing) != 1 || missing[0].Status != StatusFail {
		t.Fatalf("missing path disk check = %+v, want fail", missing)
	}
}

func writeSelfSignedCert(t *testing.T, dir string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mail.example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestCheckTLSCertsExpiryAndMismatch(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	validCert, validKey := writeSelfSignedCert(t, dir, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if got := checkTLSFilePair(validCert, validKey, now); got.Status != StatusPass {
		t.Fatalf("valid cert = %+v", got)
	}
	warnCert, warnKey := writeSelfSignedCert(t, t.TempDir(), now.Add(-time.Hour), now.Add(15*24*time.Hour))
	if got := checkTLSFilePair(warnCert, warnKey, now); got.Status != StatusWarn {
		t.Fatalf("15d cert = %+v, want warn", got)
	}
	failCert, failKey := writeSelfSignedCert(t, t.TempDir(), now.Add(-time.Hour), now.Add(3*24*time.Hour))
	if got := checkTLSFilePair(failCert, failKey, now); got.Status != StatusFail {
		t.Fatalf("3d cert = %+v, want fail", got)
	}
	if got := checkTLSFilePair(validCert, failKey, now); got.Status != StatusFail {
		t.Fatalf("mismatched key = %+v, want fail", got)
	}
}

func startMockClamd(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := ln.Close(); cErr != nil {
			t.Logf("close mock clamd: %v", cErr)
		}
	})
	go serveMockClamd(ln)
	return "tcp://" + ln.Addr().String()
}

func serveMockClamd(ln net.Listener) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	buf := make([]byte, 32)
	nr, rErr := conn.Read(buf)
	if rErr == nil && strings.Contains(string(buf[:nr]), "VERSION") {
		if nw, wErr := conn.Write([]byte("ClamAV 1.4.2/27481/Mon Dec 01 00:00:00 2026\x00")); wErr != nil || nw == 0 {
			return
		}
	}
	if cErr := conn.Close(); cErr != nil {
		return
	}
}

func TestCheckClamAV(t *testing.T) {
	if got := checkClamAV(Deps{Cfg: &config.Config{}}, time.Second); got.Status != StatusSkip {
		t.Fatalf("empty clamd = %+v, want skip", got)
	}
	addr := startMockClamd(t)
	got := checkClamAV(Deps{Cfg: &config.Config{ClamdAddr: addr}}, 2*time.Second)
	if got.Status != StatusPass || !strings.Contains(got.Detail, "27481") {
		t.Fatalf("mock clamd = %+v", got)
	}
	down := checkClamAV(Deps{Cfg: &config.Config{ClamdAddr: "tcp://127.0.0.1:1"}}, time.Second)
	if down.Status != StatusWarn {
		t.Fatalf("unreachable clamd = %+v, want warn (fail-open)", down)
	}
}

func startMockSNTP(t *testing.T, serverTime time.Time) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := pc.Close(); cErr != nil {
			t.Logf("close mock sntp: %v", cErr)
		}
	})
	go func() {
		buf := make([]byte, sntpPacketBytes)
		nr, addr, rErr := pc.ReadFrom(buf)
		if rErr != nil || nr < sntpPacketBytes {
			return
		}
		var reply [sntpPacketBytes]byte
		reply[0] = 0x1c
		sec := uint32(serverTime.Unix() + ntpEpochDelta)
		binary.BigEndian.PutUint32(reply[32:36], sec)
		binary.BigEndian.PutUint32(reply[40:44], sec)
		if nw, wErr := pc.WriteTo(reply[:], addr); wErr != nil || nw != len(reply) {
			return
		}
	}()
	return pc.LocalAddr().String()
}

func TestCheckNTPAndExitCodes(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	fixedNow := func() time.Time { return base }
	if got := checkNTP(context.Background(), Options{SkipNTP: true}, fixedNow); got.Status != StatusSkip {
		t.Fatalf("skip ntp = %+v", got)
	}
	okAddr := startMockSNTP(t, base)
	if got := checkNTP(context.Background(), Options{NTPServer: okAddr, Timeout: time.Second}, fixedNow); got.Status != StatusPass {
		t.Fatalf("aligned ntp = %+v, want pass", got)
	}
	warnAddr := startMockSNTP(t, base.Add(3*time.Second))
	if got := checkNTP(context.Background(), Options{NTPServer: warnAddr, Timeout: time.Second}, fixedNow); got.Status != StatusWarn {
		t.Fatalf("3s skew ntp = %+v, want warn", got)
	}
	failAddr := startMockSNTP(t, base.Add(10*time.Second))
	if got := checkNTP(context.Background(), Options{NTPServer: failAddr, Timeout: time.Second}, fixedNow); got.Status != StatusFail {
		t.Fatalf("10s skew ntp = %+v, want fail", got)
	}
	warnRep := Report{Summary: Summary{Pass: 1, Warn: 1}}
	if ExitCode(warnRep, false) != 0 || ExitCode(warnRep, true) != 1 {
		t.Fatalf("ExitCode warn mismatch: non-strict=%d strict=%d", ExitCode(warnRep, false), ExitCode(warnRep, true))
	}
}

func TestRunDaemonsDNSAndFormat(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if nw, err := w.Write([]byte(`{"ok":true,"version":"0.4.5"}`)); err != nil || nw == 0 {
			return
		}
	}))
	t.Cleanup(okSrv.Close)
	degSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		if nw, err := w.Write([]byte(`{"ok":false,"version":"0.4.4"}`)); err != nil || nw == 0 {
			return
		}
	}))
	t.Cleanup(degSrv.Close)
	dir := fakeDoctorDir{
		domains: []directory.DomainInfo{{Name: "example.test"}},
		targets: []directory.HealthTarget{
			{Name: "imap", URL: okSrv.URL},
			{Name: "ews", URL: degSrv.URL},
		},
	}
	rep := Run(context.Background(), Deps{
		Cfg: &config.Config{Hostname: "mail.example.test"},
		Dir: dir,
		DNSCheck: func(_ context.Context, domain string) ([]Check, error) {
			return []Check{{Name: "dns:" + domain + ":MX", Category: "dns", Status: StatusPass, Detail: "mail.example.test"}}, nil
		},
	}, Options{SkipNTP: true, Timeout: 2 * time.Second})
	if !rep.OK || rep.Summary.Warn < 2 {
		t.Fatalf("expected OK with degraded+version-mismatch warns, got %+v", rep)
	}
	text := FormatText(rep)
	if !strings.Contains(text, "cluster.versions") || !strings.Contains(text, "Summary:") {
		t.Fatalf("unexpected text format:\n%s", text)
	}
}
