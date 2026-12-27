package smtp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

type fakeLMTPSession struct {
	fakeSession
	outcomes []error
	pass     string
	emitted  int
}

func (f *fakeLMTPSession) Auth(user, pass string) bool {
	return user == "hermex-lmtp" && pass == f.pass
}

func (f *fakeLMTPSession) DataLMTP(r io.Reader, emit func(err error)) {
	body, err := io.ReadAll(r)
	if err != nil {
		emit(err)
		return
	}
	f.data = body
	f.delivered++
	for i := range f.rcpts {
		var outcome error
		if i < len(f.outcomes) {
			outcome = f.outcomes[i]
		}
		f.emitted++
		emit(outcome)
	}
}

type fakeLMTPBackend struct {
	sess *fakeLMTPSession
}

func (b fakeLMTPBackend) NewSession(string) (Session, error) {
	return b.sess, nil
}

func (b fakeLMTPBackend) NewLMTPSession(string) (Session, error) {
	return b.sess, nil
}

func closeLMTPCloser(t *testing.T, label string, c io.Closer) {
	t.Helper()
	if cerr := c.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
		t.Logf("%s close: %v", label, cerr)
	}
}

func dialLMTPServer(t *testing.T, srv *Server) (*textproto.Reader, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.AddLMTPListener(ln)
	done := make(chan struct{})
	go func() {
		if serr := srv.Start(); serr != nil && !errors.Is(serr, net.ErrClosed) {
			t.Logf("lmtp server exit: %v", serr)
		}
		close(done)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if serr := srv.Shutdown(ctx); serr != nil {
			t.Logf("lmtp shutdown: %v", serr)
		}
		closeLMTPCloser(t, "ln", ln)
		<-done
	})
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeLMTPCloser(t, "conn", conn) })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return textproto.NewReader(bufio.NewReader(conn)), conn
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lmtp.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"lmtp.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

func TestValidateLMTPListenAddrRejectsPort25(t *testing.T) {
	if err := ValidateLMTPListenAddr(":25"); err == nil {
		t.Fatal("expected RFC 2033 port 25 rejection for :25")
	}
	if err := ValidateLMTPListenAddr("127.0.0.1:25"); err == nil {
		t.Fatal("expected RFC 2033 port 25 rejection for 127.0.0.1:25")
	}
	if err := ValidateLMTPListenAddr("127.0.0.1:24"); err != nil {
		t.Fatalf("unexpected error for 127.0.0.1:24: %v", err)
	}
	if err := ValidateLMTPListenAddr(""); err != nil {
		t.Fatalf("unexpected error for empty addr: %v", err)
	}
}

func TestLMTPGreetingLHLOAndPerRecipientOrder(t *testing.T) {
	sess := &fakeLMTPSession{
		outcomes: []error{
			nil,
			&TempError{Code: 452, Message: "4.2.2 mailbox busy"},
			&PermError{Code: 550, Message: "5.2.2 mailbox full"},
			nil,
		},
	}
	srv := &Server{Backend: fakeLMTPBackend{sess: sess}, Hostname: "mail.test"}
	if err := srv.SetLMTPPolicy(LMTPPolicy{Enabled: true, AuthRequired: false, RequireTLS: false}); err != nil {
		t.Fatal(err)
	}
	r, conn := dialLMTPServer(t, srv)
	banner, err := r.ReadLine()
	if err != nil || !strings.Contains(banner, "220 mail.test LMTP") {
		t.Fatalf("banner = (%q, %v), want 220 mail.test LMTP", banner, err)
	}
	send(t, conn, "HELO relay.test\r\n")
	expect(t, r, 500)
	send(t, conn, "EHLO relay.test\r\n")
	expect(t, r, 500)
	send(t, conn, "LHLO relay.test\r\n")
	caps := readCodedReply(t, r, 250, "LHLO")
	assertLMTPCaps(t, caps)
	send(t, conn, "MAIL FROM:<sender@outside.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "DATA\r\n")
	expect(t, r, 503)
	sendLMTPRecipients(t, conn, r)
	send(t, conn, "DATA\r\n")
	expect(t, r, 354)
	send(t, conn, "Subject: multi\r\n\r\nhi\r\n.\r\n")
	assertFourLMTPReplyCodes(t, r)
}

func assertLMTPCaps(t *testing.T, caps string) {
	t.Helper()
	for _, want := range []string{"PIPELINING", "ENHANCEDSTATUSCODES", "8BITMIME"} {
		if !strings.Contains(caps, want) {
			t.Errorf("LHLO missing %s: %q", want, caps)
		}
	}
	if strings.Contains(caps, "FUTURERELEASE") {
		t.Errorf("LMTP LHLO must not advertise FUTURERELEASE: %q", caps)
	}
}

func sendLMTPRecipients(t *testing.T, conn net.Conn, r *textproto.Reader) {
	t.Helper()
	for _, rcpt := range []string{"a@acme.test", "b@acme.test", "c@acme.test", "a@acme.test"} {
		send(t, conn, fmt.Sprintf("RCPT TO:<%s>\r\n", rcpt))
		expect(t, r, 250)
	}
}

func assertFourLMTPReplyCodes(t *testing.T, r *textproto.Reader) {
	t.Helper()
	want := []string{"250 2.1.5", "452 4.2.2", "550 5.2.2", "250 2.1.5"}
	for i, prefix := range want {
		line, err := r.ReadLine()
		if err != nil {
			t.Fatalf("reply %d read error: %v", i, err)
		}
		if !strings.HasPrefix(line, prefix) {
			t.Fatalf("reply %d = %q, want prefix %q", i, line, prefix)
		}
	}
}

func TestLMTPBDATPerRecipientAndOversize(t *testing.T) {
	sess := &fakeLMTPSession{
		outcomes: []error{nil, &PermError{Code: 550, Message: "5.2.2 full"}},
	}
	srv := &Server{Backend: fakeLMTPBackend{sess: sess}, Hostname: "mail.test"}
	srv.SetMaxSize(32)
	if err := srv.SetLMTPPolicy(LMTPPolicy{Enabled: true, AuthRequired: false, RequireTLS: false}); err != nil {
		t.Fatal(err)
	}
	r, conn := dialLMTPServer(t, srv)
	expect(t, r, 220)
	send(t, conn, "LHLO relay.test\r\n")
	readCodedReply(t, r, 250, "LHLO")
	send(t, conn, "MAIL FROM:<a@b.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "RCPT TO:<one@acme.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "RCPT TO:<two@acme.test>\r\n")
	expect(t, r, 250)
	payload := "Subject: x\r\n\r\nhi"
	send(t, conn, fmt.Sprintf("BDAT %d LAST\r\n%s", len(payload), payload))
	expect(t, r, 250)
	expect(t, r, 550)

	send(t, conn, "MAIL FROM:<a@b.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "RCPT TO:<one@acme.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "RCPT TO:<two@acme.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "DATA\r\n")
	expect(t, r, 354)
	send(t, conn, strings.Repeat("A", 64)+"\r\n.\r\n")
	expect(t, r, 552)
	expect(t, r, 552)
}

func TestLMTPPolicyDisabledCIDRAndStartTLSAuth(t *testing.T) {
	sess := &fakeLMTPSession{pass: "s3cr3t"}
	tlsCfg := selfSignedTLSConfig(t)

	srvDisabled := &Server{Backend: fakeLMTPBackend{sess: sess}, Hostname: "mail.test", TLSConfig: tlsCfg}
	r, conn1 := dialLMTPServer(t, srvDisabled)
	expect(t, r, 421)
	if err := conn1.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("conn1 close: %v", err)
	}

	srvCIDR := &Server{Backend: fakeLMTPBackend{sess: sess}, Hostname: "mail.test", TLSConfig: tlsCfg}
	if err := srvCIDR.SetLMTPPolicy(LMTPPolicy{Enabled: true, AllowedCIDRs: []string{"10.0.0.0/8"}, AuthRequired: true, RequireTLS: true}); err != nil {
		t.Fatal(err)
	}
	r2, conn2 := dialLMTPServer(t, srvCIDR)
	expect(t, r2, 421)
	if err := conn2.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("conn2 close: %v", err)
	}

	srvAuth := &Server{Backend: fakeLMTPBackend{sess: sess}, Hostname: "mail.test", TLSConfig: tlsCfg}
	if err := srvAuth.SetLMTPPolicy(LMTPPolicy{Enabled: true, AllowedCIDRs: []string{"127.0.0.0/8"}, AuthRequired: true, RequireTLS: true}); err != nil {
		t.Fatal(err)
	}
	verifyLMTPStartTLSAndAuth(t, srvAuth)
}

func verifyLMTPStartTLSAndAuth(t *testing.T, srv *Server) {
	t.Helper()
	r, conn := dialLMTPServer(t, srv)
	expect(t, r, 220)
	send(t, conn, "LHLO relay.test\r\n")
	readCodedReply(t, r, 250, "LHLO")
	send(t, conn, "MAIL FROM:<a@b.test>\r\n")
	expect(t, r, 530)
	send(t, conn, "STARTTLS\r\n")
	expect(t, r, 220)
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := tc.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Logf("tc close: %v", cerr)
		}
	})
	tr := textproto.NewReader(bufio.NewReader(tc))
	send(t, tc, "LHLO relay.test\r\n")
	readCodedReply(t, tr, 250, "LHLO TLS")
	send(t, tc, "MAIL FROM:<a@b.test>\r\n")
	expect(t, tr, 530)
	auth := base64.StdEncoding.EncodeToString([]byte("\x00hermex-lmtp\x00s3cr3t"))
	send(t, tc, "AUTH PLAIN "+auth+"\r\n")
	expect(t, tr, 235)
	send(t, tc, "MAIL FROM:<a@b.test>\r\n")
	expect(t, tr, 250)
}
