package mta

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/smtp"
)

type mtaClusterAcct struct {
	pass string
	dir  string
	hs   int
}

type mtaClusterDir struct {
	servers []directory.Server
	accts   map[string]mtaClusterAcct
	locked  map[string]bool
}

func (d *mtaClusterDir) IsMailboxLocked(addr string) (bool, error) {
	return d.locked[strings.ToLower(strings.TrimSpace(addr))], nil
}

func (d *mtaClusterDir) ListServers() ([]directory.Server, error) {
	out := make([]directory.Server, len(d.servers))
	copy(out, d.servers)
	return out, nil
}

func (d *mtaClusterDir) Resolve(addr string) (string, bool) {
	a, ok := d.accts[strings.ToLower(addr)]
	return a.dir, ok
}

func (d *mtaClusterDir) ResolveRoute(addr string) (string, int, bool) {
	a, ok := d.accts[strings.ToLower(addr)]
	return a.dir, a.hs, ok
}

func (d *mtaClusterDir) Authenticate(user, pass string) (string, bool) {
	a, ok := d.accts[strings.ToLower(user)]
	if !ok || a.pass != pass {
		return "", false
	}
	return a.dir, true
}

func (d *mtaClusterDir) Privileges(user string) (directory.ServicePrivileges, bool) {
	_, ok := d.accts[strings.ToLower(user)]
	return directory.ServicePrivileges{POP3IMAP: ok, SMTP: ok}, ok
}

type fixedSpamScorer struct{ spam bool }

func (f fixedSpamScorer) Score(antispam.Input) antispam.Verdict {
	return antispam.Verdict{Spam: f.spam, Score: 10}
}

func seedQuotaMailbox(t *testing.T, path string, receiveKB, sendKB uint32, sizeBytes int) {
	t.Helper()
	st, err := objectstore.Open(path)
	mustNoErr(t, "open quota store", err)
	mustNoErr(t, "set quota", st.SetQuota(objectstore.QuotaLimits{ReceiveKB: receiveKB, SendKB: sendKB}))
	if sizeBytes > 0 {
		raw := "Subject: Big\r\n\r\n" + strings.Repeat("A", sizeBytes) + "\r\n"
		if _, err := st.AppendMessage(int64(mapi.PrivateFIDInbox), []byte(raw), time.Now(), 0); err != nil {
			t.Fatal(err)
		}
	}
	mustClose(t, st)
}

func TestMTAClusterCrossPodDeliveryAndNoOrphanLocalStore(t *testing.T) {
	t.Cleanup(DisableClusterDelivery)
	secret := []byte("mta-cluster-secret")
	pod0Root := t.TempDir()
	pod1Root := t.TempDir()
	alicePod0 := filepath.Join(pod0Root, "alice")
	bobPod1 := filepath.Join(pod1Root, "bob")

	pod0Dir := &mtaClusterDir{accts: map[string]mtaClusterAcct{
		"alice@hermex.test": {pass: "pw", dir: alicePod0, hs: 0},
		"bob@hermex.test":   {pass: "pw", dir: filepath.Join(pod0Root, "bob-must-never-exist"), hs: 1},
	}}
	pod1Dir := &mtaClusterDir{accts: map[string]mtaClusterAcct{
		"bob@hermex.test": {pass: "pw", dir: bobPod1, hs: 1},
	}}
	pod1Router := cluster.NewRouter(1, false, pod1Dir, pod1Dir, nil)
	pod1TS := httptest.NewServer(NewClusterHandler(pod1Dir, pod1Router, secret, nil))
	defer pod1TS.Close()

	pod0Dir.servers = []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: pod1TS.URL, Enabled: true}}
	pod0Router := cluster.NewRouter(0, false, pod0Dir, pod0Dir, nil)
	EnableClusterDelivery(pod0Router, secret, nil)

	assertMixedSMTPAndRelayDelivery(t, pod0Dir, alicePod0, bobPod1, pod0Root)
}

func assertMixedSMTPAndRelayDelivery(t *testing.T, pod0Dir *mtaClusterDir, alicePod0, bobPod1, pod0Root string) {
	t.Helper()
	b := &Backend{Accounts: pod0Dir, Scorer: fixedSpamScorer{spam: true}}
	sess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "new session", err)
	mustNoErr(t, "MAIL FROM", sess.Mail("ext@example.net", smtp.MailParams{}))
	mustNoErr(t, "RCPT alice", sess.Rcpt("alice@hermex.test", smtp.RcptParams{}))
	mustNoErr(t, "RCPT bob", sess.Rcpt("bob@hermex.test", smtp.RcptParams{}))
	mustNoErr(t, "DATA", sess.Data(strings.NewReader("Subject: CrossPodJunk\r\n\r\nspam payload\r\n")))

	assertMessageInFolder(t, alicePod0, int64(mapi.PrivateFIDJunk), "CrossPodJunk")
	assertMessageInFolder(t, bobPod1, int64(mapi.PrivateFIDJunk), "CrossPodJunk")

	if _, err := os.Stat(filepath.Join(pod0Root, "bob-must-never-exist")); !os.IsNotExist(err) {
		t.Fatalf("remote mailbox created locally on pod0: stat err=%v", err)
	}
	unres, err := DeliverAndRelay(pod0Dir, nil, "alice@hermex.test", []string{"bob@hermex.test"}, []byte("Subject: DirectAPI\r\n\r\nhello\r\n"), time.Now())
	mustNoErr(t, "DeliverAndRelay", err)
	wantEq(t, "unresolved count", len(unres), 0)
	assertMessageInFolder(t, bobPod1, int64(mapi.PrivateFIDInbox), "DirectAPI")
}

func assertMessageInFolder(t *testing.T, path string, fid int64, wantSub string) {
	t.Helper()
	st, err := objectstore.OpenExisting(path)
	mustNoErr(t, "open delivered store "+path, err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(fid)
	mustNoErr(t, "list msgs", err)
	if len(msgs) == 0 {
		t.Fatalf("no messages in folder %d of %s", fid, path)
	}
	for idx := range msgs {
		raw, err := st.GetMessageRaw(fid, msgs[idx].UID)
		mustNoErr(t, "read msg raw", err)
		if strings.Contains(string(raw), wantSub) {
			return
		}
	}
	t.Fatalf("%q not found in folder %d of %s", wantSub, fid, path)
}

func TestMTAClusterRemoteQuotasAndHostileGuards(t *testing.T) {
	t.Cleanup(DisableClusterDelivery)
	secret := []byte("mta-cluster-secret")
	bobPod1 := filepath.Join(t.TempDir(), "bob")
	seedQuotaMailbox(t, bobPod1, 1, 1, 2048)

	pod1Dir := &mtaClusterDir{accts: map[string]mtaClusterAcct{"bob@hermex.test": {pass: "pw", dir: bobPod1, hs: 1}}}
	pod1Router := cluster.NewRouter(1, false, pod1Dir, pod1Dir, nil)
	pod1TS := httptest.NewServer(NewClusterHandler(pod1Dir, pod1Router, secret, nil))
	defer pod1TS.Close()

	pod0Dir := &mtaClusterDir{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: pod1TS.URL, Enabled: true}},
		accts:   map[string]mtaClusterAcct{"bob@hermex.test": {pass: "pw", dir: filepath.Join(t.TempDir(), "absent"), hs: 1}},
	}
	EnableClusterDelivery(cluster.NewRouter(0, true, pod0Dir, pod0Dir, nil), secret, nil)

	assertRemoteReceiveAndSendQuota(t, pod0Dir)
	assertClusterHandlerRejectsHostileCalls(t, pod1TS.URL, secret)
}

func assertRemoteReceiveAndSendQuota(t *testing.T, pod0Dir *mtaClusterDir) {
	t.Helper()
	b := &Backend{Accounts: pod0Dir}
	sess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "new session", err)
	mustNoErr(t, "MAIL FROM", sess.Mail("ext@example.net", smtp.MailParams{}))
	rcptErr := sess.Rcpt("bob@hermex.test", smtp.RcptParams{})
	var perm *smtp.PermError
	if !errors.As(rcptErr, &perm) {
		t.Fatalf("overReceiveQuota error = %v, want *smtp.PermError", rcptErr)
	}

	subSess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "sub session", err)
	subAuth, ok := subSess.(smtp.Authenticator)
	if !ok || !subAuth.Auth("bob@hermex.test", "pw") {
		t.Fatal("Auth(bob) failed")
	}
	mailErr := subSess.Mail("bob@hermex.test", smtp.MailParams{})
	if !errors.As(mailErr, &perm) {
		t.Fatalf("overSendQuota error = %v, want *smtp.PermError", mailErr)
	}
}

func assertClusterHandlerRejectsHostileCalls(t *testing.T, baseURL string, secret []byte) {
	t.Helper()
	resp, err := http.Post(baseURL+ClusterDeliverPath, "application/json", strings.NewReader("{}"))
	mustNoErr(t, "unsigned deliver", err)
	wantEq(t, "unsigned status", resp.StatusCode, http.StatusForbidden)
	mustClose(t, resp.Body)

	req, err := http.NewRequest(http.MethodPost, baseURL+ClusterQuotaPath, strings.NewReader(`{"address":"bob@hermex.test","kind":"receive","target_node":1}`))
	mustNoErr(t, "build req", err)
	mustNoErr(t, "stamp", cluster.StampOutboundHTTP(req, []byte("wrong-secret"), 0, "1.2.3.4", time.Now()))
	resp2, err := http.DefaultClient.Do(req)
	mustNoErr(t, "wrong secret do", err)
	wantEq(t, "wrong secret status", resp2.StatusCode, http.StatusForbidden)
	mustClose(t, resp2.Body)

	reqNode, err := http.NewRequest(http.MethodPost, baseURL+ClusterQuotaPath, strings.NewReader(`{"address":"bob@hermex.test","kind":"receive","target_node":2}`))
	mustNoErr(t, "build node req", err)
	mustNoErr(t, "stamp", cluster.StampOutboundHTTP(reqNode, secret, 0, "1.2.3.4", time.Now()))
	resp3, err := http.DefaultClient.Do(reqNode)
	mustNoErr(t, "wrong node do", err)
	wantEq(t, "wrong node status", resp3.StatusCode, http.StatusConflict)
	mustClose(t, resp3.Body)
}

func TestMTAClusterDefersWithTempErrorWhenTargetPodDown(t *testing.T) {
	t.Cleanup(DisableClusterDelivery)
	pod0Dir := &mtaClusterDir{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true}},
		accts:   map[string]mtaClusterAcct{"bob@hermex.test": {pass: "pw", dir: filepath.Join(t.TempDir(), "absent"), hs: 1}},
	}
	EnableClusterDelivery(cluster.NewRouter(0, true, pod0Dir, pod0Dir, nil), []byte("secret"), nil)

	b := &Backend{Accounts: pod0Dir}
	sess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "new session", err)
	mustNoErr(t, "MAIL FROM", sess.Mail("ext@example.net", smtp.MailParams{}))
	mustNoErr(t, "RCPT bob", sess.Rcpt("bob@hermex.test", smtp.RcptParams{}))
	dataErr := sess.Data(strings.NewReader("Subject: DownPod\r\n\r\nbody\r\n"))
	if _, ok := errors.AsType[*smtp.TempError](dataErr); !ok {
		t.Fatalf("down pod DATA error = %v, want *smtp.TempError", dataErr)
	}
}

func TestMTARemoteSentCopyExclusiveViaPodBridge(t *testing.T) {
	t.Cleanup(DisablePodBridge)
	sharedDir := t.TempDir()
	st, err := objectstore.Open(sharedDir)
	mustNoErr(t, "open shared", err)
	mustNoErr(t, "set sent copy", st.SetSentCopyConfig(objectstore.SentCopyConfig{ForSendAs: true, Exclusive: true}))
	mustClose(t, st)

	pod1Dir := &mtaClusterDir{accts: map[string]mtaClusterAcct{
		"shared@hermex.test": {pass: "pw", dir: sharedDir, hs: 1},
		"alice@hermex.test":  {pass: "pw", dir: t.TempDir(), hs: 0},
	}}
	secret := []byte("sentcopy-pod-secret")
	h := podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts: pod1Dir,
		Secret:   secret,
		NodeID:   1,
	})
	ts := httptest.NewTLSServer(h)
	defer ts.Close()

	pod0Dir := &mtaClusterDir{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: ts.URL, Enabled: true}},
		accts: map[string]mtaClusterAcct{
			"shared@hermex.test": {pass: "pw", dir: filepath.Join(t.TempDir(), "remote-absent-shared"), hs: 1},
			"alice@hermex.test":  {pass: "pw", dir: t.TempDir(), hs: 0},
		},
	}
	EnablePodBridge(podbridge.NewClient(cluster.NewRouter(0, false, pod0Dir, pod0Dir, nil), secret, nil))

	msg := []byte("From: shared@hermex.test\r\nTo: ext@example.net\r\nSubject: Remote SentCopy\r\n\r\nhi\r\n")
	if !fileRepresentedCopy(pod0Dir, "alice@hermex.test", msg, time.Now()) {
		t.Fatal("fileRepresentedCopy = false, want true (Exclusive remote copy)")
	}
	stCheck, err := objectstore.OpenExisting(sharedDir)
	mustNoErr(t, "reopen shared", err)
	defer mustClose(t, stCheck)
	msgs, err := stCheck.ListMessages(int64(mapi.PrivateFIDSentItems))
	mustNoErr(t, "list sent items", err)
	wantEq(t, "remote sent items count", len(msgs), 1)
}

func TestMTATempFailsLockedMailboxMove(t *testing.T) {
	dir := &mtaClusterDir{
		accts:  map[string]mtaClusterAcct{"alice@hermex.test": {pass: "pw", dir: t.TempDir(), hs: 0}},
		locked: map[string]bool{"alice@hermex.test": true},
	}
	b := &Backend{Accounts: dir}
	sess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "new session", err)
	mustNoErr(t, "MAIL FROM", sess.Mail("ext@example.net", smtp.MailParams{}))
	mustNoErr(t, "RCPT alice", sess.Rcpt("alice@hermex.test", smtp.RcptParams{}))
	dataErr := sess.Data(strings.NewReader("Subject: MoveLock\r\n\r\nbody\r\n"))
	var te *smtp.TempError
	if !errors.As(dataErr, &te) || !strings.Contains(te.Message, "4.3.2") {
		t.Fatalf("locked DATA err = %v, want *smtp.TempError 4.3.2", dataErr)
	}
}

func TestMTAClusterFailsFastWithTempErrorWhenCircuitOpen(t *testing.T) {
	t.Cleanup(DisableClusterDelivery)
	pod0Dir := &mtaClusterDir{
		servers: []directory.Server{{ID: 1, Name: "pod1", InternalHTTPURL: "http://127.0.0.1:1", Enabled: true}},
		accts:   map[string]mtaClusterAcct{"bob@hermex.test": {pass: "pw", dir: "/nonexistent/bob", hs: 1}},
	}
	r := cluster.NewRouter(0, false, pod0Dir, pod0Dir, nil)
	for i := 0; i < 3; i++ {
		r.RecordNodeFailure(1, "down")
	}
	EnableClusterDelivery(r, []byte("mta-cb-secret"), nil)

	b := &Backend{Accounts: pod0Dir}
	sess, err := b.NewSession("203.0.113.10:2525")
	mustNoErr(t, "new session", err)
	mustNoErr(t, "MAIL", sess.Mail("ext@example.net", smtp.MailParams{}))
	mustNoErr(t, "RCPT", sess.Rcpt("bob@hermex.test", smtp.RcptParams{}))
	dataErr := sess.Data(strings.NewReader("Subject: CircuitOpen\r\n\r\nbody\r\n"))
	var te *smtp.TempError
	if !errors.As(dataErr, &te) {
		t.Fatalf("circuit-open DATA err = %v, want *smtp.TempError", dataErr)
	}
}
