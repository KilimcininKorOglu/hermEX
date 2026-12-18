package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/tlstest"
)

func TestWorkerOnAttemptCapturesTLSDeferAndBounce(t *testing.T) {
	assertAttemptTLSDelivered(t)
	assertAttemptOutcome(t, "450 4.2.1 try later", "relay_deferred", "deferred", 450)
	assertAttemptOutcome(t, "550 5.1.1 user unknown", "bounce", "bounced", 550)
}

func assertAttemptTLSDelivered(t *testing.T) {
	t.Helper()
	ln, sp, now := openTraceTLSEnv(t)
	defer closeListener(t, ln)
	defer closeSpool(t, sp)
	var got []AttemptTrace
	w := &Worker{
		Spool:       sp,
		HeloName:    "mail.local.test",
		Router:      func(string) ([]string, error) { return []string{"mx.remote.test"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
		MaxAttempts: 2,
		OnAttempt:   func(tr AttemptTrace) { got = append(got, tr) },
	}
	sent, err := w.ProcessDue(context.Background(), now)
	if err != nil || sent != 1 || len(got) != 1 {
		t.Fatalf("ProcessDue sent=%d err=%v attempts=%+v", sent, err, got)
	}
	if got[0].Stage != "relay_delivered" || got[0].Status != "delivered" || got[0].SMTPCode != 250 || !strings.HasPrefix(got[0].TLSVersion, "TLS 1.") {
		t.Fatalf("unexpected delivered attempt trace: %+v", got[0])
	}
}

func assertAttemptOutcome(t *testing.T, reply, wantStage, wantStatus string, wantCode int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeListener(t, ln)
	go serveTraceMX(ln, nil, reply)

	sp, err := Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSpool(t, sp)
	now := time.Now().UTC()
	if err := sp.Enqueue("alice@local.test", []string{"bob@remote.test"}, []byte("Subject: Hi\r\n\r\nBody"), now); err != nil {
		t.Fatal(err)
	}
	var got []AttemptTrace
	w := &Worker{
		Spool:       sp,
		HeloName:    "mail.local.test",
		Router:      func(string) ([]string, error) { return []string{"mx.remote.test"}, nil },
		Dialer:      func(string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
		MaxAttempts: 3,
		OnAttempt:   func(tr AttemptTrace) { got = append(got, tr) },
	}
	if _, err := w.ProcessDue(context.Background(), now); err != nil {
		t.Fatalf("ProcessDue err=%v", err)
	}
	if len(got) != 1 || got[0].Stage != wantStage || got[0].Status != wantStatus || got[0].SMTPCode != wantCode {
		t.Fatalf("attempt trace = %+v, want stage=%s status=%s code=%d", got, wantStage, wantStatus, wantCode)
	}
}

type traceMXSession struct {
	conn       net.Conn
	reader     *bufio.Reader
	tlsCfg     *tls.Config
	finalReply string
}

func serveTraceMX(ln net.Listener, tlsCfg *tls.Config, finalReply string) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer closeConnQuiet(conn)
	if _, err := conn.Write([]byte("220 mx.remote.test ESMTP\r\n")); err != nil {
		return
	}
	st := &traceMXSession{
		conn:       conn,
		reader:     bufio.NewReader(conn),
		tlsCfg:     tlsCfg,
		finalReply: finalReply,
	}
	for {
		line, rErr := st.reader.ReadString('\n')
		if rErr != nil {
			return
		}
		if !st.handleLine(strings.ToUpper(strings.TrimSpace(line))) {
			return
		}
	}
}

func (st *traceMXSession) handleLine(upper string) bool {
	switch {
	case strings.HasPrefix(upper, "EHLO"):
		return st.writeEHLO()
	case upper == "STARTTLS" && st.tlsCfg != nil:
		return st.upgradeTLS()
	case strings.HasPrefix(upper, "MAIL FROM:") || strings.HasPrefix(upper, "RCPT TO:"):
		return st.writeLine("250 ok\r\n")
	case upper == "DATA":
		return st.handleData()
	case upper == "QUIT":
		st.writeLine("221 bye\r\n")
		return false
	default:
		return true
	}
}

func (st *traceMXSession) writeLine(msg string) bool {
	_, err := st.conn.Write([]byte(msg))
	return err == nil
}

func (st *traceMXSession) writeEHLO() bool {
	if st.tlsCfg != nil {
		return st.writeLine("250-mx.remote.test\r\n250 STARTTLS\r\n")
	}
	return st.writeLine("250-mx.remote.test\r\n250 8BITMIME\r\n")
}

func (st *traceMXSession) upgradeTLS() bool {
	if !st.writeLine("220 go ahead\r\n") {
		return false
	}
	tc := tls.Server(st.conn, st.tlsCfg)
	if tc.Handshake() != nil {
		return false
	}
	st.conn = tc
	st.reader = bufio.NewReader(st.conn)
	st.tlsCfg = nil
	return true
}

func (st *traceMXSession) handleData() bool {
	if !st.writeLine("354 end with dot\r\n") {
		return false
	}
	for {
		dl, dErr := st.reader.ReadString('\n')
		if dErr != nil || dl == ".\r\n" || dl == ".\n" {
			break
		}
	}
	return st.writeLine(st.finalReply + "\r\n")
}

func closeListener(t *testing.T, ln net.Listener) {
	t.Helper()
	if err := ln.Close(); err != nil {
		t.Errorf("close listener: %v", err)
	}
}

func closeSpool(t *testing.T, sp *Spool) {
	t.Helper()
	if err := sp.Close(); err != nil {
		t.Errorf("close spool: %v", err)
	}
}

func closeConnQuiet(c net.Conn) {
	if err := c.Close(); err != nil {
		return
	}
}

func openTraceTLSEnv(t *testing.T) (net.Listener, *Spool, time.Time) {
	t.Helper()
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go serveTraceMX(ln, srvTLS, "250 2.0.0 ok")
	sp, err := Open(filepath.Join(t.TempDir(), "relay.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := sp.Enqueue("alice@local.test", []string{"bob@remote.test"}, []byte("Subject: Hi\r\n\r\nBody"), now); err != nil {
		t.Fatal(err)
	}
	return ln, sp, now
}
