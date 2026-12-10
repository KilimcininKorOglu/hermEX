package relay

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/config"
	"hermex/internal/mtasts"
	hsmtp "hermex/internal/smtp"
	"hermex/internal/tlstest"
)

type captureSession struct {
	mu       sync.Mutex
	mailArgs []hsmtp.MailParams
	rcptArgs []hsmtp.RcptParams
	bodies   [][]byte
}

func (s *captureSession) Mail(from string, params hsmtp.MailParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if from != "" {
		s.mailArgs = append(s.mailArgs, params)
	}
	return nil
}

func (s *captureSession) Rcpt(to string, params hsmtp.RcptParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to != "" {
		s.rcptArgs = append(s.rcptArgs, params)
	}
	return nil
}

func (s *captureSession) Data(r io.Reader) error {
	all, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.bodies = append(s.bodies, all)
	s.mu.Unlock()
	return nil
}

func (s *captureSession) Reset()        {}
func (s *captureSession) Logout() error { return nil }

func startCapturedTLSSink(t *testing.T, withTLS bool) (string, *captureSession, *x509.CertPool) {
	t.Helper()
	sess := &captureSession{}
	be := funcBackend(func() hsmtp.Session { return sess })
	srv := &hsmtp.Server{Backend: be, Hostname: "127.0.0.1"}
	var pool *x509.CertPool
	if withTLS {
		certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		tc, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
		if err != nil {
			t.Fatal(err)
		}
		srv.TLSConfig = tc
		pemBytes, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatal(err)
		}
		pool = x509.NewCertPool()
		pool.AppendCertsFromPEM(pemBytes)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.AddListener(ln)
	go func() {
		if serr := srv.Start(); serr != nil && !errors.Is(serr, net.ErrClosed) {
			t.Logf("sink serve: %v", serr)
		}
	}()
	t.Cleanup(func() {
		if cerr := srv.Shutdown(context.Background()); cerr != nil {
			t.Logf("sink shutdown: %v", cerr)
		}
	})
	return ln.Addr().String(), sess, pool
}

type funcBackend func() hsmtp.Session

func (f funcBackend) NewSession(string) (hsmtp.Session, error) { return f(), nil }

func TestRequireTLSEnforcedAndBounce(t *testing.T) {
	plainAddr, plainSess, pool := startCapturedTLSSink(t, false)
	tlsAddr, tlsSess, tlsPool := startCapturedTLSSink(t, true)
	if pool != nil {
		t.Fatal("expected nil pool on plain sink")
	}
	assertPlainRejectsRequireTLS(t, plainAddr, plainSess)
	assertTLSDeliversRequireTLS(t, tlsAddr, tlsSess, tlsPool)
}

func assertPlainRejectsRequireTLS(t *testing.T, plainAddr string, plainSess *captureSession) {
	t.Helper()
	sp := openSpool(t)
	t0 := time.Unix(4_000_000, 0).UTC()
	body := []byte("From: a@local\r\nTLS-Required: No\r\nSubject: req\r\n\r\nhi\r\n")
	mustNoErr(t, sp.EnqueueDSNWithOptions("a@local", "HDRS", "e-1",
		[]DSNRecipient{{Addr: "b@remote", Notify: "FAILURE"}}, body, t0, EnqueueOptions{RequireTLS: true}), "enqueue")

	var bouncedErr error
	w := &Worker{
		Spool: sp, HeloName: "127.0.0.1",
		Router:   func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Dialer:   func(string) (net.Conn, error) { return net.Dial("tcp", plainAddr) },
		OnGiveUp: func(it Item, cause error) error { bouncedErr = cause; return nil },
	}
	if sent, err := w.ProcessDue(context.Background(), t0); err != nil || sent != 0 {
		t.Fatalf("ProcessDue plain = (%d, %v), want (0, nil)", sent, err)
	}
	if reqErr, ok := errors.AsType[*RequireTLSError](bouncedErr); !ok || reqErr == nil {
		t.Fatalf("OnGiveUp cause = %T (%v), want *RequireTLSError", bouncedErr, bouncedErr)
	}
	if len(plainSess.mailArgs) != 0 {
		t.Fatalf("message leaked to non-TLS MX")
	}
}

func assertTLSDeliversRequireTLS(t *testing.T, tlsAddr string, tlsSess *captureSession, tlsPool *x509.CertPool) {
	t.Helper()
	sp2 := openSpool(t)
	t0 := time.Unix(4_000_000, 0).UTC()
	body := []byte("From: a@local\r\nSubject: req\r\n\r\nhi\r\n")
	mustNoErr(t, sp2.EnqueueDSNWithOptions("a@local", "FULL", "e-2",
		[]DSNRecipient{{Addr: "b@remote", Notify: "SUCCESS", ORCPT: "rfc822;b@remote"}},
		body, t0, EnqueueOptions{RequireTLS: true}), "enqueue2")
	var deliveredRemoteDSN bool
	w2 := &Worker{
		Spool: sp2, HeloName: "127.0.0.1", RootCAs: tlsPool,
		Router:      func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", tlsAddr) },
		OnDelivered: func(it Item, host string, remoteDSN bool) error { deliveredRemoteDSN = remoteDSN; return nil },
	}
	if sent, err := w2.ProcessDue(context.Background(), t0); err != nil || sent != 1 {
		t.Fatalf("ProcessDue TLS = (%d, %v), want (1, nil)", sent, err)
	}
	if !deliveredRemoteDSN || len(tlsSess.mailArgs) != 1 || !tlsSess.mailArgs[0].RequireTLS {
		t.Fatalf("unexpected TLS delivery state: remoteDSN=%v mailArgs=%+v", deliveredRemoteDSN, tlsSess.mailArgs)
	}
	if tlsSess.mailArgs[0].RET != "FULL" || tlsSess.mailArgs[0].ENVID != "e-2" || tlsSess.rcptArgs[0].Notify != "SUCCESS" {
		t.Fatalf("DSN params mismatch: mail=%+v rcpt=%+v", tlsSess.mailArgs[0], tlsSess.rcptArgs[0])
	}
}

func TestTLSRequiredNoRelaxesMTASTSEnforce(t *testing.T) {
	plainAddr, plainSess, unusedPool := startCapturedTLSSink(t, false)
	if unusedPool != nil {
		t.Fatal("expected nil")
	}
	sp := openSpool(t)
	t0 := time.Unix(4_100_000, 0).UTC()
	body := []byte("From: a@local\r\nTLS-Required: No\r\n\r\nhello\r\n")
	mustNoErr(t, sp.Enqueue("a@local", []string{"b@remote.test"}, body, t0), "enqueue")

	w := &Worker{
		Spool:    sp,
		HeloName: "127.0.0.1",
		Router:   func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Dialer:   func(string) (net.Conn, error) { return net.Dial("tcp", plainAddr) },
		Policy: func(string) (*mtasts.Policy, error) {
			return &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"127.0.0.1"}}, nil
		},
	}
	if sent, err := w.ProcessDue(context.Background(), t0); err != nil || sent != 1 {
		t.Fatalf("TLS-Required: No relaxed send = (%d, %v), want (1, nil)", sent, err)
	}
	if len(plainSess.bodies) != 1 {
		t.Fatalf("expected 1 delivered body, got %d", len(plainSess.bodies))
	}
}

func TestOnDeliveredNoDSNAndOnDelayedSingleShot(t *testing.T) {
	assertOnDeliveredWithoutRemoteDSN(t)
	assertOnDelayedSingleShot(t)
}

func assertOnDeliveredWithoutRemoteDSN(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := ln.Close(); cerr != nil {
			t.Logf("close ln: %v", cerr)
		}
	})
	go serveNoDSNSink(ln)

	sp := openSpool(t)
	t0 := time.Unix(4_200_000, 0).UTC()
	mustNoErr(t, sp.EnqueueDSN("a@local", "", "", []DSNRecipient{{Addr: "b@remote", Notify: "SUCCESS"}}, []byte("hi\r\n"), t0), "enqueue")

	calledDelivered := false
	w := &Worker{
		Spool: sp, HeloName: "mx.test",
		Router:      func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
		OnDelivered: func(it Item, host string, remoteDSN bool) error { calledDelivered = !remoteDSN; return nil },
	}
	if sent, err := w.ProcessDue(context.Background(), t0); err != nil || sent != 1 || !calledDelivered {
		t.Fatalf("OnDelivered check = (sent=%d, err=%v, called=%v)", sent, err, calledDelivered)
	}
}

func assertOnDelayedSingleShot(t *testing.T) {
	t.Helper()
	t0 := time.Unix(4_200_000, 0).UTC()
	delayCount := 0
	spDelay := openSpool(t)
	mustNoErr(t, spDelay.EnqueueDSN("a@local", "", "e-delay", []DSNRecipient{{Addr: "b@remote", Notify: "DELAY"}}, []byte("hi\r\n"), t0), "enqueue delay")
	wDelay := &Worker{
		Spool: spDelay, HeloName: "mx.test", Backoff: time.Second, MaxAttempts: 5,
		Router:    func(string) ([]string, error) { return []string{"127.0.0.1"}, nil },
		Dialer:    func(string) (net.Conn, error) { return nil, errors.New("421 temporary failure") },
		OnDelayed: func(Item, error) error { delayCount++; return nil },
	}
	wDelay.SetDSNDelay(time.Hour)
	if sent1, err := wDelay.ProcessDue(context.Background(), t0.Add(2*time.Hour)); err != nil || sent1 != 0 {
		t.Fatalf("ProcessDue delay 1 = (%d, %v)", sent1, err)
	}
	if sent2, err := wDelay.ProcessDue(context.Background(), t0.Add(3*time.Hour)); err != nil || sent2 != 0 {
		t.Fatalf("ProcessDue delay 2 = (%d, %v)", sent2, err)
	}
	if delayCount != 1 {
		t.Fatalf("OnDelayed called %d times, want 1", delayCount)
	}
}

func serveNoDSNSink(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleNoDSNConn(c)
	}
}

func handleNoDSNConn(c net.Conn) {
	defer func() {
		if cerr := c.Close(); cerr != nil {
			return
		}
	}()
	w := bufio.NewWriter(c)
	r := bufio.NewReader(c)
	writeLine(w, "220 mx.test ESMTP")
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				writeLine(w, "250 2.0.0 ok")
			}
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToUpper(trimmed), "EHLO"):
			writeLine(w, "250-mx.test\r\n250 8BITMIME")
		case strings.EqualFold(trimmed, "DATA"):
			inData = true
			writeLine(w, "354 go")
		case strings.EqualFold(trimmed, "QUIT"):
			writeLine(w, "221 bye")
			return
		default:
			writeLine(w, "250 ok")
		}
	}
}

func writeLine(w *bufio.Writer, s string) {
	if n, err := w.WriteString(s + "\r\n"); err != nil || n == 0 {
		return
	}
	if err := w.Flush(); err != nil {
		return
	}
}
