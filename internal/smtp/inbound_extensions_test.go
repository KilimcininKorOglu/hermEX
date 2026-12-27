package smtp

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

type rrvsPeerFakeSession struct {
	fakeSession
	peerAddr string
	peerHelo string
	peerUser string
	rrvsErr  error
	gotRRVS  []string
}

func (s *rrvsPeerFakeSession) SetPeer(remoteAddr, helo, login string) {
	s.peerAddr = remoteAddr
	s.peerHelo = helo
	s.peerUser = login
}

func (s *rrvsPeerFakeSession) CheckRRVS(addr string, _ time.Time, _ string) error {
	s.gotRRVS = append(s.gotRRVS, addr)
	return s.rrvsErr
}

func dialSMTPTranscript(t *testing.T, srv *Server) (*bufio.Reader, net.Conn) {
	t.Helper()
	ln := serveOn(t, srv)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, conn) })
	return bufio.NewReader(conn), conn
}

func readSMTPReplyBlock(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read reply: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			return strings.Join(lines, "\n")
		}
	}
}

func sendAndRead(t *testing.T, conn net.Conn, br *bufio.Reader, cmd string) string {
	t.Helper()
	if _, err := conn.Write([]byte(cmd + "\r\n")); err != nil {
		t.Fatalf("write %q: %v", cmd, err)
	}
	return readSMTPReplyBlock(t, br)
}

type rrvsFakeBackend struct{ sess Session }

func (b rrvsFakeBackend) NewSession(_ string) (Session, error) { return b.sess, nil }

func TestRRVSExtensionAndHeader(t *testing.T) {
	sess := &rrvsPeerFakeSession{rrvsErr: &PermError{Code: 550, Message: "5.7.17 mailbox owner has changed"}}
	srv := &Server{Backend: rrvsFakeBackend{sess: sess}, Hostname: "mail.test"}
	srv.SetRRVSConfig(RRVSConfig{Enabled: true})
	br, conn := dialSMTPTranscript(t, srv)
	if b := readSMTPReplyBlock(t, br); !strings.HasPrefix(b, "220") {
		t.Fatalf("banner = %q, want 220", b)
	}

	ehlo := sendAndRead(t, conn, br, "EHLO client.test")
	if !strings.Contains(ehlo, "RRVS") {
		t.Fatalf("EHLO missing RRVS: %s", ehlo)
	}
	sendAndRead(t, conn, br, "MAIL FROM:<a@b.test>")
	if r := sendAndRead(t, conn, br, "RCPT TO:<u@c.test> RRVS=2020-01-01T00:00:00.5Z"); !strings.HasPrefix(r, "501") {
		t.Fatalf("fractional seconds must fail 501, got %s", r)
	}
	if r := sendAndRead(t, conn, br, "RCPT TO:<u@c.test> RRVS=2020-01-01T00:00:00Z;X"); !strings.HasPrefix(r, "501") {
		t.Fatalf("invalid RRVS action must fail 501, got %s", r)
	}
	if r := sendAndRead(t, conn, br, "RCPT TO:<u@c.test> RRVS=2020-01-01T00:00:00Z;R"); !strings.Contains(r, "5.7.17") {
		t.Fatalf("RRVS reject expected 550 5.7.17, got %s", r)
	}
	assertRRVSHeaderCheck(t, srv, sess)
}

func assertRRVSHeaderCheck(t *testing.T, srv *Server, sess *rrvsPeerFakeSession) {
	t.Helper()
	sess.gotRRVS = nil
	br, conn := dialSMTPTranscript(t, srv)
	if b := readSMTPReplyBlock(t, br); !strings.HasPrefix(b, "220") {
		t.Fatalf("banner = %q, want 220", b)
	}
	sendAndRead(t, conn, br, "EHLO client.test")
	sendAndRead(t, conn, br, "MAIL FROM:<a@b.test>")
	sendAndRead(t, conn, br, "RCPT TO:<u@c.test>")
	if r := sendAndRead(t, conn, br, "DATA"); !strings.HasPrefix(r, "354") {
		t.Fatalf("DATA expected 354, got %s", r)
	}
	body := "From: a@b.test\r\nRequire-Recipient-Valid-Since: u@c.test; Sat, 1 Jun 2013 09:23:01 -0700\r\n\r\nhi\r\n."
	if r := sendAndRead(t, conn, br, body); !strings.Contains(r, "5.7.17") {
		t.Fatalf("RRVS header expected 550 5.7.17, got %s", r)
	}
}

func TestNoSolicitingParamHeaderAndReceivedTrace(t *testing.T) {
	sess := &fakeSession{}
	srv := &Server{Backend: &fakeBackend{sess: sess}, Hostname: "mail.test"}
	srv.SetNoSolicitingConfig(NoSolicitingConfig{Enabled: true, Keywords: []string{"com.example:ADV"}})
	br, conn := dialSMTPTranscript(t, srv)
	if b := readSMTPReplyBlock(t, br); !strings.HasPrefix(b, "220") {
		t.Fatalf("banner = %q, want 220", b)
	}

	ehlo := sendAndRead(t, conn, br, "EHLO client.test")
	if !strings.Contains(ehlo, "NO-SOLICITING com.example:ADV") {
		t.Fatalf("EHLO missing NO-SOLICITING keyword: %s", ehlo)
	}
	if r := sendAndRead(t, conn, br, "MAIL FROM:<a@b.test> SOLICIT=123bad"); !strings.HasPrefix(r, "501") {
		t.Fatalf("bad SOLICIT must return 501, got %s", r)
	}
	sendAndRead(t, conn, br, "MAIL FROM:<a@b.test> SOLICIT=com.example:ADV")
	if r := sendAndRead(t, conn, br, "RCPT TO:<u@c.test>"); !strings.Contains(r, "SOLICIT=com.example:ADV") {
		t.Fatalf("expected 550 SOLICIT echo, got %s", r)
	}
	sendAndRead(t, conn, br, "MAIL FROM:<a@b.test> SOLICIT=org.other:NEWS")
	sendAndRead(t, conn, br, "RCPT TO:<u@c.test>")
	sendAndRead(t, conn, br, "DATA")
	if r := sendAndRead(t, conn, br, "From: a@b.test\r\nSubject: ok\r\n\r\nhello\r\n."); !strings.HasPrefix(r, "250") {
		t.Fatalf("non-matching SOLICIT should accept, got %s", r)
	}
	if !strings.Contains(string(sess.data), "(SOLICIT=org.other:NEWS)") {
		t.Fatalf("Received trace missing SOLICIT comment: %q", string(sess.data))
	}
}

func TestXClientTrustAndReplayPrevention(t *testing.T) {
	sess := &rrvsPeerFakeSession{}
	srv := &Server{Backend: rrvsFakeBackend{sess: sess}, Hostname: "mail.test"}
	if err := srv.SetXClientConfig(XClientConfig{TrustedCIDRs: []string{"192.0.2.0/24"}, AllowLogin: false}); err != nil {
		t.Fatal(err)
	}
	br, conn := dialSMTPTranscript(t, srv)
	if b := readSMTPReplyBlock(t, br); !strings.HasPrefix(b, "220") {
		t.Fatalf("banner = %q, want 220", b)
	}
	if ehlo := sendAndRead(t, conn, br, "EHLO client.test"); strings.Contains(ehlo, "XCLIENT") {
		t.Fatalf("untrusted peer must not see XCLIENT: %s", ehlo)
	}
	if r := sendAndRead(t, conn, br, "XCLIENT ADDR=203.0.113.5"); !strings.HasPrefix(r, "550") {
		t.Fatalf("untrusted XCLIENT must fail 550, got %s", r)
	}

	assertTrustedXClient(t, srv, sess)
}

func assertTrustedXClient(t *testing.T, srv *Server, sess *rrvsPeerFakeSession) {
	t.Helper()
	if err := srv.SetXClientConfig(XClientConfig{TrustedCIDRs: []string{"127.0.0.1/32"}, AllowLogin: true}); err != nil {
		t.Fatal(err)
	}
	br2, conn2 := dialSMTPTranscript(t, srv)
	if b := readSMTPReplyBlock(t, br2); !strings.HasPrefix(b, "220") {
		t.Fatalf("banner = %q, want 220", b)
	}
	if ehlo := sendAndRead(t, conn2, br2, "EHLO proxy.test"); !strings.Contains(ehlo, "XCLIENT NAME ADDR PORT PROTO HELO DESTADDR DESTPORT LOGIN") {
		t.Fatalf("trusted peer missing XCLIENT LOGIN cap: %s", ehlo)
	}
	if r := sendAndRead(t, conn2, br2, "XCLIENT ADDR=203.0.113.9 PORT=4444 HELO=real.mx LOGIN=alice+40test"); !strings.HasPrefix(r, "220") {
		t.Fatalf("trusted XCLIENT expected 220, got %s", r)
	}
	if sess.peerAddr != "203.0.113.9:4444" || sess.peerHelo != "real.mx" || sess.peerUser != "alice@test" {
		t.Fatalf("unexpected peer override: addr=%s helo=%s user=%s", sess.peerAddr, sess.peerHelo, sess.peerUser)
	}
	if r := sendAndRead(t, conn2, br2, "XCLIENT ADDR=198.51.100.1"); !strings.HasPrefix(r, "550") {
		t.Fatalf("second XCLIENT after ADDR must fail 550, got %s", r)
	}
}

func TestGreetPauseEarlyTalkerAndExempt(t *testing.T) {
	srv := &Server{Backend: &fakeBackend{sess: &fakeSession{}}, Hostname: "mail.test"}
	if err := srv.SetGreetPauseConfig(GreetPauseConfig{Duration: 250 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	ln := serveOn(t, srv)
	earlyConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, earlyConn) })
	if _, wErr := earlyConn.Write([]byte("EHLO bot.invalid\r\n")); wErr != nil {
		t.Fatal(wErr)
	}
	replyLine := readSMTPReplyBlock(t, bufio.NewReader(earlyConn))
	if !strings.HasPrefix(replyLine, "554 5.7.1") {
		t.Fatalf("early talker expected 554 5.7.1, got %q", replyLine)
	}

	if err := srv.SetGreetPauseConfig(GreetPauseConfig{Duration: 500 * time.Millisecond, ExemptCIDRs: []string{"127.0.0.1/32"}}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	exemptConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, exemptConn) })
	banner := readSMTPReplyBlock(t, bufio.NewReader(exemptConn))
	if !strings.HasPrefix(banner, "220 mail.test") || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("exempt peer delayed or rejected: %q in %v", banner, time.Since(start))
	}
}
