package imap

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

type fakeIMAPMobilePush struct {
	enabled bool
	topic   string
	saved   []directory.MobilePushDevice
}

func (f *fakeIMAPMobilePush) ResolveEffectiveAPNSConfig(username string) (bool, string, error) {
	return f.enabled, f.topic, nil
}

func (f *fakeIMAPMobilePush) UpsertMobilePushDevice(dev directory.MobilePushDevice) (directory.MobilePushDevice, error) {
	f.saved = append(f.saved, dev)
	return dev, nil
}

func (f *fakeIMAPMobilePush) EnqueueMobilePushNotification(username, mailbox, sender, subject string, unread int, now int64) (int, error) {
	return 1, nil
}

func readUntilTag(t *testing.T, r *bufio.Reader, tag string) []string {
	t.Helper()
	var lines []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read failed waiting for %s: %v", tag, err)
		}
		trimmed := strings.TrimRight(line, "\r\n")
		lines = append(lines, trimmed)
		if strings.HasPrefix(trimmed, tag+" ") {
			return lines
		}
	}
}

func writeIMAPLine(t *testing.T, c net.Conn, line string) {
	t.Helper()
	if _, err := c.Write([]byte(line + "\r\n")); err != nil {
		t.Fatalf("write %q: %v", line, err)
	}
}

func openTestIMAPMailbox(t *testing.T) string {
	t.Helper()
	mboxDir := t.TempDir()
	st, serr := objectstore.Open(mboxDir)
	if serr != nil {
		t.Fatal(serr)
	}
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	return mboxDir
}

func startXAppleTestConn(t *testing.T, mp *fakeIMAPMobilePush) (net.Conn, *bufio.Reader, <-chan struct{}) {
	t.Helper()
	auth := directory.StaticAccounts{"alice@test": {Password: "secret", MailboxPath: openTestIMAPMailbox(t)}}
	srv := &Server{Auth: auth, MobilePush: mp}
	cli, srvConn := net.Pipe()
	t.Cleanup(func() {
		if err := cli.Close(); err != nil {
			t.Logf("close cli: %v", err)
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handle(srvConn)
	}()
	if err := cli.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return cli, bufio.NewReader(cli), done
}

func assertXAppleCmd(t *testing.T, cli net.Conn, r *bufio.Reader, tag, cmd, want string) []string {
	t.Helper()
	writeIMAPLine(t, cli, tag+" "+cmd)
	resp := readUntilTag(t, r, tag)
	if !strings.Contains(resp[len(resp)-1], want) {
		t.Fatalf("%s expected %s, got %v", tag, want, resp)
	}
	return resp
}

func TestXApplePushServiceCapabilityAndRegistration(t *testing.T) {
	mp := &fakeIMAPMobilePush{enabled: true, topic: "com.hermex.mail"}
	cli, r, done := startXAppleTestConn(t, mp)
	greeting, err := r.ReadString('\n')
	if err != nil || !strings.Contains(greeting, "XAPPLEPUSHSERVICE") {
		t.Fatalf("expected XAPPLEPUSHSERVICE capability in greeting: %q err=%v", greeting, err)
	}

	assertXAppleCmd(t, cli, r, "a001", `XAPPLEPUSHSERVICE aps-version 2 aps-account-id acc1 aps-device-token 0123456789abcdef0123456789abcdef mailboxes (INBOX)`, "NO")
	assertXAppleCmd(t, cli, r, "a002", `LOGIN alice@test secret`, "OK")
	assertXAppleCmd(t, cli, r, "a003", `XAPPLEPUSHSERVICE aps-version 2 aps-account-id acc1 aps-device-token not-hex-token mailboxes (INBOX)`, "BAD")

	okResp := assertXAppleCmd(t, cli, r, "a004", `XAPPLEPUSHSERVICE aps-version 2 aps-account-id acc1 aps-device-token 0123456789ABCDEF0123456789abcdef aps-subtopic com.apple.mobilemail mailboxes (INBOX Sent)`, "OK")
	if !strings.Contains(strings.Join(okResp, "\n"), `aps-topic "com.hermex.mail"`) {
		t.Fatalf("unexpected xapple response: %v", okResp)
	}
	if len(mp.saved) != 1 || mp.saved[0].Protocol != directory.MobilePushProtocolIMAPXApple || len(mp.saved[0].Mailboxes) != 2 {
		t.Fatalf("unexpected saved device: %+v", mp.saved)
	}
	assertXAppleCmd(t, cli, r, "a005", `LOGOUT`, "OK")
	<-done
}
