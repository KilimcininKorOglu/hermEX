package smtp

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"hermex/internal/tlstest"
)

type tlsObserverSession struct {
	mu     sync.Mutex
	states []tls.ConnectionState
}

func (s *tlsObserverSession) Mail(string, MailParams) error { return nil }
func (s *tlsObserverSession) Rcpt(string, RcptParams) error { return nil }
func (s *tlsObserverSession) Data(r io.Reader) error {
	_, err := io.ReadAll(r)
	return err
}
func (s *tlsObserverSession) Reset()        {}
func (s *tlsObserverSession) Logout() error { return nil }
func (s *tlsObserverSession) SetTLSState(st tls.ConnectionState) {
	s.mu.Lock()
	s.states = append(s.states, st)
	s.mu.Unlock()
}

type tlsObserverBackend struct {
	mu   sync.Mutex
	sess []*tlsObserverSession
}

func (b *tlsObserverBackend) NewSession(string) (Session, error) {
	s := &tlsObserverSession{}
	b.mu.Lock()
	b.sess = append(b.sess, s)
	b.mu.Unlock()
	return s, nil
}

func TestTLSObserverReportsSTARTTLSAndImplicitTLS(t *testing.T) {
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	assertObserverSTARTTLS(t, tlsCfg)
	assertObserverImplicitTLS(t, tlsCfg)
}

func assertObserverSTARTTLS(t *testing.T, tlsCfg *tls.Config) {
	t.Helper()
	be := &tlsObserverBackend{}
	srv := &Server{Backend: be, Hostname: "mail.test", TLSConfig: tlsCfg}
	c1, c2 := openLoopbackConnPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handle(c1)
	}()
	r := bufio.NewReader(c2)
	readSMTPGreeting(t, r)
	writeSMTPLine(t, c2, "EHLO client.test\r\n")
	readSMTPEHLOReply(t, r)
	writeSMTPLine(t, c2, "STARTTLS\r\n")
	readSMTPGreeting(t, r)
	tc := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.test"})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("STARTTLS handshake: %v", err)
	}
	writeSMTPLine(t, tc, "QUIT\r\n")
	readSMTPGreeting(t, bufio.NewReader(tc))
	if err := tc.Close(); err != nil {
		t.Errorf("close tls: %v", err)
	}
	<-done
	wantObservedTLS(t, be, "STARTTLS")
}

func assertObserverImplicitTLS(t *testing.T, tlsCfg *tls.Config) {
	t.Helper()
	be := &tlsObserverBackend{}
	srv := &Server{Backend: be, Hostname: "mail.test"}
	c1, c2 := openLoopbackConnPair(t)
	sc := tls.Server(c1, tlsCfg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handle(sc)
	}()
	tc := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.test"})
	if err := tc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := tc.Handshake(); err != nil {
		t.Fatalf("implicit TLS handshake: %v", err)
	}
	r := bufio.NewReader(tc)
	readSMTPGreeting(t, r)
	writeSMTPLine(t, tc, "QUIT\r\n")
	readSMTPGreeting(t, r)
	if err := tc.Close(); err != nil {
		t.Errorf("close tls: %v", err)
	}
	<-done
	wantObservedTLS(t, be, "implicit TLS")
}

func wantObservedTLS(t *testing.T, be *tlsObserverBackend, label string) {
	t.Helper()
	be.mu.Lock()
	defer be.mu.Unlock()
	if len(be.sess) != 1 || len(be.sess[0].states) != 1 {
		t.Fatalf("%s: expected 1 observed TLS state, got sess=%d", label, len(be.sess))
	}
	st := be.sess[0].states[0]
	if st.Version < tls.VersionTLS12 || st.CipherSuite == 0 {
		t.Fatalf("%s: invalid TLS state version=%#x cipher=%#x", label, st.Version, st.CipherSuite)
	}
}

func readSMTPGreeting(t *testing.T, r *bufio.Reader) {
	t.Helper()
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
}

func readSMTPEHLOReply(t *testing.T, r *bufio.Reader) {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read ehlo: %v", err)
		}
		if len(line) >= 4 && line[3] == ' ' {
			return
		}
	}
}

func writeSMTPLine(t *testing.T, w io.Writer, line string) {
	t.Helper()
	if _, err := io.WriteString(w, line); err != nil {
		t.Fatalf("write %q: %v", line, err)
	}
}

func openLoopbackConnPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := ln.Close(); cErr != nil {
			t.Errorf("close listener: %v", cErr)
		}
	}()
	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		srvCh <- c
	}()
	client, dErr := net.Dial("tcp", ln.Addr().String())
	if dErr != nil {
		t.Fatal(dErr)
	}
	select {
	case server := <-srvCh:
		return server, client
	case aErr := <-errCh:
		if cErr := client.Close(); cErr != nil {
			t.Errorf("close client: %v", cErr)
		}
		t.Fatal(aErr)
		return nil, nil
	}
}
