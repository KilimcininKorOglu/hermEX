package smtp

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// A transcript test compares the server's replies BYTE FOR BYTE, not by reply
// code, pinning enhanced status codes, reply text, EHLO line order, and
// continuation separators.

// transcript drives one session and collects each reply verbatim.
type transcript struct {
	t    *testing.T
	sess *fakeSession
	conn net.Conn
	br   *bufio.Reader
}

// newTranscript opens a session against a server with the given size limit
// (0 disables it, which also omits the EHLO SIZE line).
func newTranscript(t *testing.T, maxSize int64) *transcript {
	t.Helper()
	sess := &fakeSession{}
	srv := &Server{Backend: &fakeBackend{sess: sess}, Hostname: "mail.test"}
	srv.SetMaxSize(maxSize)
	ln := serveOn(t, srv)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mustClose(t, conn) })
	return &transcript{t: t, sess: sess, conn: conn, br: bufio.NewReader(conn)}
}

// readReply reads one complete reply: continuation lines (a "-" in the fourth
// column) up to the final line, joined by "\n" so a mismatch reads as one block.
func (x *transcript) readReply() string {
	x.t.Helper()
	var lines []string
	for {
		line, err := x.br.ReadString('\n')
		if err != nil {
			x.t.Fatalf("read reply: %v (so far %q)", err, lines)
		}
		line = strings.TrimRight(line, "\r\n")
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			return strings.Join(lines, "\n")
		}
	}
}

// exchange writes a client line and asserts the whole reply verbatim.
func (x *transcript) exchange(sent, want string) {
	x.t.Helper()
	if _, err := x.conn.Write([]byte(sent)); err != nil {
		x.t.Fatalf("write %q: %v", sent, err)
	}
	if got := x.readReply(); got != want {
		x.t.Errorf("after %q\n got: %s\nwant: %s", sent, got, want)
	}
}

// banner asserts the connection greeting.
func (x *transcript) banner(want string) {
	x.t.Helper()
	if got := x.readReply(); got != want {
		x.t.Errorf("banner\n got: %s\nwant: %s", got, want)
	}
}

const ehloCapabilities = "250-mail.test Hello client.test\n" +
	"250-PIPELINING\n" +
	"250-8BITMIME\n" +
	"250-ENHANCEDSTATUSCODES\n" +
	"250-SMTPUTF8\n" +
	"250-CHUNKING\n" +
	"250-BINARYMIME\n" +
	"250-MT-PRIORITY\n" +
	"250-DSN\n" +
	"250-RRVS\n" +
	"250-DELIVERBY 60\n"

const ehloReply = ehloCapabilities + "250 LIMITS RCPTMAX=1000 MAILMAX=100 RCPTDOMAINMAX=100"

func ehloReplyWithSize(limit string) string {
	return ehloCapabilities + "250-LIMITS RCPTMAX=1000 MAILMAX=100 RCPTDOMAINMAX=100\n250 SIZE " + limit
}

// TestTranscriptServiceAndSequence pins the replies to the service commands, the
// unknown verb, and every sequence error the command loop can report.
func TestTranscriptServiceAndSequence(t *testing.T) {
	x := newTranscript(t, 0)
	x.banner("220 mail.test ESMTP hermEX")

	x.exchange("MAIL FROM:<alice@test>\r\n", "503 5.5.1 send HELO/EHLO first")
	wantEq(x.t, x.sess.from, "", "sender after pre-EHLO MAIL")
	x.exchange("VRFY bob@test\r\n", "252 2.1.5 Cannot VRFY user, but will accept message and attempt delivery")
	x.exchange("EXPN staff@test\r\n", "502 5.5.1 EXPN not available")
	x.exchange("HELP\r\n", "214 2.0.0 hermEX ESMTP; supported: HELO EHLO MAIL RCPT DATA BDAT RSET NOOP QUIT (RFC 5321)")
	x.exchange("FROBNICATE\r\n", "500 5.0.0 command not recognized")
	x.exchange("NOOP\r\n", "250 2.0.0 OK")

	x.exchange("EHLO client.test\r\n", ehloReply)
	x.exchange("HELO client.test\r\n", "250 2.0.0 mail.test")

	x.exchange("RCPT TO:<bob@test>\r\n", "503 5.0.0 need MAIL before RCPT")
	wantEq(x.t, len(x.sess.rcpts), 0, "rcpts after pre-MAIL RCPT")
	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("DATA\r\n", "503 5.0.0 need RCPT before DATA")
	wantEq(x.t, x.sess.delivered, 0, "delivered after pre-RCPT DATA")

	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptParameterRejections pins the reply to every malformed MAIL or
// RCPT parameter the loop refuses before the backend is consulted.
func TestTranscriptParameterRejections(t *testing.T) {
	x := newTranscript(t, 64)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReplyWithSize("64"))

	x.exchange("MAIL alice@test\r\n", "501 5.0.0 syntax: MAIL FROM:<address>")
	x.exchange("MAIL FROM:<alice@test> SIZE=1000\r\n", "552 5.3.4 message size exceeds limit")
	x.exchange("MAIL FROM:<alice@test> MT-PRIORITY=42\r\n", "501 5.5.2 syntax error in MT-PRIORITY parameter")
	x.exchange("MAIL FROM:<alice@test> RET=PARTIAL\r\n", "501 5.5.4 syntax error in DSN parameter")
	x.exchange("MAIL FROM:<posıta@örnek.test>\r\n", "550 5.6.7 non-ASCII address requires the SMTPUTF8 extension")
	wantEq(x.t, x.sess.from, "", "sender after rejected MAIL parameters")

	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("RCPT bob@test\r\n", "501 5.0.0 syntax: RCPT TO:<address>")
	x.exchange("RCPT TO:<bob@test> NOTIFY=SOMETIMES\r\n", "501 5.5.4 syntax error in DSN parameter")
	x.exchange("RCPT TO:<alıcı@örnek.test>\r\n", "553 5.6.7 non-ASCII address requires the SMTPUTF8 extension")
	wantEq(x.t, len(x.sess.rcpts), 0, "rcpts after rejected RCPT parameters")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptDataPath pins the DATA exchange, including the bare 354
// intermediate (no enhanced code).
func TestTranscriptDataPath(t *testing.T) {
	x := newTranscript(t, 0)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReply)
	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("RCPT TO:<bob@test>\r\n", "250 2.0.0 OK")
	x.exchange("DATA\r\n", "354 end data with <CR><LF>.<CR><LF>")
	x.exchange("Subject: hi\r\n\r\nbody\r\n.\r\n", "250 2.0.0 OK")
	wantEq(x.t, x.sess.delivered, 1, "delivered after DATA")

	x.exchange("RCPT TO:<bob@test>\r\n", "503 5.0.0 need MAIL before RCPT")
	x.exchange("RSET\r\n", "250 2.0.0 OK")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptDataSizeRejection pins the over-limit body reply.
func TestTranscriptDataSizeRejection(t *testing.T) {
	x := newTranscript(t, 64)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReplyWithSize("64"))
	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("RCPT TO:<bob@test>\r\n", "250 2.0.0 OK")
	x.exchange("DATA\r\n", "354 end data with <CR><LF>.<CR><LF>")
	x.exchange("Subject: hi\r\n\r\n"+strings.Repeat("x", 500)+"\r\n.\r\n", "552 5.0.0 message exceeds size limit")
	wantEq(x.t, x.sess.delivered, 0, "delivered after size rejection")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptBDATPath pins the CHUNKING exchange.
func TestTranscriptBDATPath(t *testing.T) {
	x := newTranscript(t, 0)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReply)

	x.exchange("BDAT 5\r\nhello", "503 5.5.1 need MAIL and RCPT before BDAT")
	x.exchange("BDAT nonsense\r\n", "501 5.5.4 syntax: BDAT <chunk-size> [LAST]")
	wantEq(x.t, x.sess.delivered, 0, "delivered before valid BDAT")

	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("RCPT TO:<bob@test>\r\n", "250 2.0.0 OK")
	x.exchange("BDAT 6\r\nfirst ", "250 2.0.0 6 octets received")
	x.exchange("BDAT 5 LAST\r\nchunk", "250 2.0.0 OK")
	wantEq(x.t, x.sess.delivered, 1, "delivered after BDAT LAST")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptBDATPoisonedTransaction pins what an oversized chunk leaves
// behind: the transaction is refused until RSET, and DATA cannot rescue it.
func TestTranscriptBDATPoisonedTransaction(t *testing.T) {
	x := newTranscript(t, 8)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReplyWithSize("8"))
	x.exchange("MAIL FROM:<alice@test>\r\n", "250 2.0.0 OK")
	x.exchange("RCPT TO:<bob@test>\r\n", "250 2.0.0 OK")

	x.exchange("BDAT 20\r\n"+strings.Repeat("x", 20), "552 5.3.4 message size exceeds limit")
	x.exchange("BDAT 3\r\nabc", "503 5.5.0 BDAT transaction failed; send RSET")
	x.exchange("DATA\r\n", "503 5.5.1 DATA not allowed after BDAT; send RSET")
	wantEq(x.t, x.sess.delivered, 0, "delivered on poisoned BDAT")
	x.exchange("RSET\r\n", "250 2.0.0 OK")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptBinaryMIMERequiresBDAT pins the reply a BODY=BINARYMIME
// transaction gets when the client sends DATA instead of BDAT.
func TestTranscriptBinaryMIMERequiresBDAT(t *testing.T) {
	x := newTranscript(t, 0)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReply)
	x.exchange("MAIL FROM:<alice@test> BODY=BINARYMIME\r\n", "250 2.0.0 OK")
	x.exchange("RCPT TO:<bob@test>\r\n", "250 2.0.0 OK")
	x.exchange("DATA\r\n", "503 5.5.1 BINARYMIME requires BDAT, not DATA")
	wantEq(x.t, x.sess.delivered, 0, "delivered when BINARYMIME sent DATA")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}

// TestTranscriptAuthUnavailable pins the AUTH and STARTTLS refusal replies.
func TestTranscriptAuthUnavailable(t *testing.T) {
	x := newTranscript(t, 0)
	x.banner("220 mail.test ESMTP hermEX")
	x.exchange("EHLO client.test\r\n", ehloReply)
	x.exchange("AUTH PLAIN\r\n", "503 5.5.1 AUTH not available")
	x.exchange("STARTTLS\r\n", "502 5.0.0 STARTTLS not available")
	x.exchange("QUIT\r\n", "221 2.0.0 mail.test closing connection")
}
