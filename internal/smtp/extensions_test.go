package smtp

import (
	"bufio"
	"encoding/base64"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"hermex/internal/config"
	"hermex/internal/tlstest"
)

func TestFutureReleaseSubmissionOnlyAndValidation(t *testing.T) {
	// Source: RFC 4865 §3, §4.2, and §5.2.2.
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sess := &authSession{user: "alice@test", pass: "secret"}
	subSrv := startSubmissionServerWithClock(t, sess, fixedNow)

	// Non-submission port MUST NOT advertise FUTURERELEASE and MUST reject HOLDFOR.
	assertInboundRejectsFutureRelease(t, subSrv.inbound)

	// Submission port MUST advertise FUTURERELEASE and validate HOLDFOR/HOLDUNTIL.
	tr, tconn := dialTLS(t, subSrv.submission, subSrv.certPath)
	send(t, tconn, "EHLO c.test\r\n")
	ehlo := readCodedReply(t, tr, 250, "submission EHLO")
	if !strings.Contains(ehlo, "FUTURERELEASE 604800 2026-12-31T12:00:00Z") {
		t.Fatalf("submission EHLO missing FUTURERELEASE line:\n%s", ehlo)
	}
	if !strings.Contains(ehlo, "DELIVERBY 60") || !strings.Contains(ehlo, "LIMITS RCPTMAX=1000 MAILMAX=100 RCPTDOMAINMAX=100") {
		t.Fatalf("submission EHLO missing DELIVERBY or LIMITS:\n%s", ehlo)
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00alice@test\x00secret"))
	send(t, tconn, "AUTH PLAIN "+cred+"\r\n")
	expect(t, tr, 235)

	assertValidHoldParams(t, tr, tconn, fixedNow)
	assertRejectedHoldParams(t, tr, tconn)
}

func startSubmissionServerWithClock(t *testing.T, sess Session, now time.Time) submissionServer {
	t.Helper()
	certPath, keyPath, err := tlstest.SelfSigned(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := (&config.Config{TLSCert: certPath, TLSKey: keyPath}).TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Backend:   sessionBackend{sess},
		Hostname:  "mail.test",
		TLSConfig: tlsCfg,
		Now:       func() time.Time { return now },
	}
	sub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.AddSubmissionListener(sub)
	srv.AddListener(in)
	startServer(t, srv, sub, in)
	return submissionServer{submission: sub.Addr().String(), inbound: in.Addr().String(), certPath: certPath}
}

func assertInboundRejectsFutureRelease(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, conn)
	r := textproto.NewReader(bufio.NewReader(conn))
	expect(t, r, 220)
	send(t, conn, "EHLO c.test\r\n")
	ehlo := readCodedReply(t, r, 250, "inbound EHLO")
	if strings.Contains(ehlo, "FUTURERELEASE") {
		t.Fatalf("RFC 4865 §4.2(2) violated: FUTURERELEASE advertised on non-submission port:\n%s", ehlo)
	}
	send(t, conn, "MAIL FROM:<a@test> HOLDFOR=60\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 501, "inbound HOLDFOR"), "5.5.4 ", "inbound HOLDFOR enhanced code")
}

func assertValidHoldParams(t *testing.T, tr *textproto.Reader, conn net.Conn, fixedNow time.Time) {
	t.Helper()
	send(t, conn, "MAIL FROM:<alice@test> HOLDFOR=3600\r\n")
	expect(t, tr, 250)
	send(t, conn, "RSET\r\n")
	expect(t, tr, 250)
	until := fixedNow.Add(2 * time.Hour).Format(time.RFC3339)
	send(t, conn, "MAIL FROM:<alice@test> HOLDUNTIL="+until+"\r\n")
	expect(t, tr, 250)
	send(t, conn, "RSET\r\n")
	expect(t, tr, 250)
}

func assertRejectedHoldParams(t *testing.T, tr *textproto.Reader, conn net.Conn) {
	t.Helper()
	cases := []string{
		"HOLDFOR=0",
		"HOLDFOR=604801",
		"HOLDFOR=060",
		"HOLDUNTIL=2026-12-24T12:00:00+03:00",
		"HOLDUNTIL=2026-12-24T11:00:00Z",
		"HOLDUNTIL=2027-01-10T12:00:00Z",
		"HOLDFOR=60 HOLDUNTIL=2026-12-24T13:00:00Z",
		"HOLDFOR=120 BY=60;N",
	}
	for _, params := range cases {
		send(t, conn, "MAIL FROM:<alice@test> "+params+"\r\n")
		wantReplyPrefix(t, readCodedReply(t, tr, 501, "bad "+params), "5.5.4 ", "enhanced code for "+params)
	}
}

func TestDeliverByValidationOnWire(t *testing.T) {
	// Source: RFC 2852 §3 and §4.
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sess := &fakeSession{}
	srv := &Server{Backend: &fakeBackend{sess: sess}, Hostname: "mail.test", Now: func() time.Time { return fixedNow }}
	srv.SetDeliverByConfig(DeliverByConfig{Enabled: true, MinByTime: 60})
	ln := serveOn(t, srv)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, conn)
	r := textproto.NewReader(bufio.NewReader(conn))
	expect(t, r, 220)
	send(t, conn, "EHLO c.test\r\n")
	ehlo := readCodedReply(t, r, 250, "EHLO")
	if !strings.Contains(ehlo, "DELIVERBY 60") {
		t.Fatalf("EHLO missing DELIVERBY 60:\n%s", ehlo)
	}

	// Mode N allows zero and negative by-time; trace flag T preserved.
	send(t, conn, "MAIL FROM:<alice@test> BY=-30;NT\r\n")
	expect(t, r, 250)
	wantEq(t, sess.lastMail.DeliverByMode, "N", "mode N")
	wantEq(t, sess.lastMail.DeliverByTrace, true, "trace T")
	wantEq(t, sess.lastMail.DeliverByAt, fixedNow.Add(-30*time.Second), "past DeliverByAt")

	// Mode R with <= 0 is 501 5.5.4; below min-by-time is 555 5.5.4.
	send(t, conn, "MAIL FROM:<alice@test> BY=0;R\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 501, "BY=0;R"), "5.5.4 ", "BY=0;R enhanced code")
	send(t, conn, "MAIL FROM:<alice@test> BY=30;R\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 555, "BY=30;R"), "5.5.4 ", "BY=30;R enhanced code")
	send(t, conn, "MAIL FROM:<alice@test> BY=60;R\r\n")
	expect(t, r, 250)
	wantEq(t, sess.lastMail.DeliverByMode, "R", "mode R")
}

func TestLimitsEnforcementCountsAllCommandsAndDomains(t *testing.T) {
	// Source: RFC 9422 §3.3, §4.1, §4.2, and §4.3.
	sess := &fakeSession{}
	srv := &Server{Backend: &fakeBackend{sess: sess}, Hostname: "mail.test"}
	srv.SetLimitsConfig(LimitsConfig{MailMax: 2, RcptMax: 2, RcptDomainMax: 1})
	ln := serveOn(t, srv)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer mustClose(t, conn)
	r := textproto.NewReader(bufio.NewReader(conn))
	expect(t, r, 220)
	send(t, conn, "EHLO c.test\r\n")
	ehlo := readCodedReply(t, r, 250, "EHLO")
	if !strings.Contains(ehlo, "LIMITS RCPTMAX=2 MAILMAX=2 RCPTDOMAINMAX=1") {
		t.Fatalf("EHLO missing LIMITS line:\n%s", ehlo)
	}

	send(t, conn, "MAIL FROM:<a@one.test>\r\n")
	expect(t, r, 250)
	// First RCPT succeeds for one.test; second RCPT to two.test hits RCPTDOMAINMAX=1.
	send(t, conn, "RCPT TO:<u1@one.test>\r\n")
	expect(t, r, 250)
	send(t, conn, "RCPT TO:<u2@two.test>\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 452, "RCPTDOMAINMAX"), "4.5.3 ", "RCPTDOMAINMAX code")
	// Third RCPT hits RCPTMAX=2 even though the second RCPT was rejected.
	send(t, conn, "RCPT TO:<u3@one.test>\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 452, "RCPTMAX"), "4.5.3 ", "RCPTMAX code")

	send(t, conn, "RSET\r\n")
	expect(t, r, 250)
	send(t, conn, "MAIL FROM:<a@one.test>\r\n")
	expect(t, r, 250)
	// Third MAIL in session hits MAILMAX=2.
	send(t, conn, "MAIL FROM:<a@one.test>\r\n")
	wantReplyPrefix(t, readCodedReply(t, r, 452, "MAILMAX"), "4.5.3 ", "MAILMAX code")
}
