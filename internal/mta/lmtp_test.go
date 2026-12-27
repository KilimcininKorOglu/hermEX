package mta

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

type lmtpTestDir struct {
	mtaClusterDir
	localDomains map[string]bool
}

func (d *lmtpTestDir) IsLocalDomain(dom string) (bool, error) {
	return d.localDomains[strings.ToLower(strings.TrimSpace(dom))], nil
}

func (d *lmtpTestDir) ListDomains() ([]directory.DomainInfo, error) {
	out := make([]directory.DomainInfo, 0, len(d.localDomains))
	var id int64 = 1
	for dom := range d.localDomains {
		out = append(out, directory.DomainInfo{ID: id, Name: dom})
		id++
	}
	return out, nil
}

func newTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pod1.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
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

func TestLMTPSessionAuthAndNoExternalRelay(t *testing.T) {
	dir := &lmtpTestDir{
		localDomains: map[string]bool{"acme.test": true},
		mtaClusterDir: mtaClusterDir{
			accts: map[string]mtaClusterAcct{
				"alice@acme.test": {pass: "userpw", dir: filepath.Join(t.TempDir(), "alice"), hs: 0},
				"full@acme.test":  {pass: "userpw", dir: filepath.Join(t.TempDir(), "full"), hs: 0},
			},
		},
	}
	seedQuotaMailbox(t, dir.accts["full@acme.test"].dir, 1, 0, 2048)
	b := &Backend{Accounts: dir, LMTPSecret: []byte("pod-shared-secret")}
	rawSess, err := b.NewLMTPSession("127.0.0.1:42000")
	mustNoErr(t, "NewLMTPSession", err)
	sess := rawSess.(*session)

	if sess.Auth("hermex-lmtp", "wrong") {
		t.Fatal("accepted wrong LMTP shared secret")
	}
	if !sess.Auth("hermex-lmtp", "pod-shared-secret") {
		t.Fatal("rejected valid LMTP shared secret")
	}
	if sess.authUser != "" {
		t.Fatalf("LMTP auth must not set authUser, got %q", sess.authUser)
	}
	mustNoErr(t, "MAIL hosted sender over LMTP", sess.Mail("alice@acme.test", smtp.MailParams{}))
	if err := sess.Rcpt("outside@external.test", smtp.RcptParams{}); err == nil || !strings.Contains(err.Error(), "relay denied") {
		t.Fatalf("LMTP allowed external relay: %v", err)
	}
	mustNoErr(t, "RCPT alice 1", sess.Rcpt("alice@acme.test", smtp.RcptParams{}))
	mustNoErr(t, "RCPT alice duplicate", sess.Rcpt("alice@acme.test", smtp.RcptParams{}))
	assertLMTPDuplicateAndQuota(t, sess)
}

func assertLMTPDuplicateAndQuota(t *testing.T, sess *session) {
	t.Helper()
	var outcomes []error
	sess.DataLMTP(strings.NewReader("Subject: lmtp\r\n\r\nhello\r\n"), func(e error) {
		outcomes = append(outcomes, e)
	})
	if len(outcomes) != 2 || outcomes[0] != nil || outcomes[1] != nil {
		t.Fatalf("duplicate LMTP outcomes = %v, want [nil nil]", outcomes)
	}
	if err := sess.Rcpt("full@acme.test", smtp.RcptParams{}); err == nil || !strings.Contains(err.Error(), "5.2.2") {
		t.Fatalf("expected 5.2.2 quota rejection for full mailbox, got %v", err)
	}
}

func TestClusterDeliveryPrefersInternalLMTPAndFallsBackToHTTP(t *testing.T) {
	t.Cleanup(DisableClusterDelivery)
	secret := []byte("cluster-lmtp-secret")
	pod1Dir := filepath.Join(t.TempDir(), "bob")
	dir := &lmtpTestDir{
		localDomains: map[string]bool{"acme.test": true},
		mtaClusterDir: mtaClusterDir{
			accts: map[string]mtaClusterAcct{
				"bob@acme.test": {pass: "pw", dir: pod1Dir, hs: 1},
			},
		},
	}
	var httpHits atomic.Int32
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	lmtpAddr := startLocalPodLMTP(t, dir, secret)
	dir.servers = []directory.Server{
		{ID: 0, Name: "pod0", Enabled: true},
		{ID: 1, Name: "pod1", Enabled: true, InternalHTTPURL: httpSrv.URL, InternalLMTPAddr: lmtpAddr},
	}
	router := cluster.NewRouter(0, false, dir, dir, nil)
	EnableClusterDeliveryWithHostname(router, secret, "pod0.test", nil)

	tg := target{addr: "bob@acme.test", path: pod1Dir, homeserver: 1, remote: true}
	err := deliverRemoteTargetLMTPFirst("pod0.test", tg, "alice@external.test", []byte("Subject: via-lmtp\r\n\r\nbody\r\n"), nil, int64(mapi.PrivateFIDInbox), deliveryMeta{}, time.Now())
	mustNoErr(t, "deliver via LMTP", err)
	if httpHits.Load() != 0 {
		t.Fatalf("expected HTTP fallback not used when LMTP succeeded, hits=%d", httpHits.Load())
	}
	verifyInboxHasOne(t, pod1Dir)

	dir.servers[1].InternalLMTPAddr = "127.0.0.1:1"
	mustNoErr(t, "refresh router", router.Refresh())
	err = deliverRemoteTargetLMTPFirst("pod0.test", tg, "alice@external.test", []byte("Subject: fallback\r\n\r\nbody\r\n"), nil, int64(mapi.PrivateFIDInbox), deliveryMeta{}, time.Now())
	mustNoErr(t, "fallback to HTTP", err)
	if httpHits.Load() != 1 {
		t.Fatalf("expected 1 HTTP fallback hit when LMTP unreachable, got %d", httpHits.Load())
	}
}

type pod1LocalDir struct {
	inner *lmtpTestDir
}

func (p pod1LocalDir) Resolve(addr string) (string, bool) {
	return p.inner.Resolve(addr)
}

func (p pod1LocalDir) IsLocalDomain(dom string) (bool, error) {
	return p.inner.IsLocalDomain(dom)
}

func (p pod1LocalDir) ListDomains() ([]directory.DomainInfo, error) {
	return p.inner.ListDomains()
}

func startLocalPodLMTP(t *testing.T, dir *lmtpTestDir, secret []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &smtp.Server{
		Backend:   &Backend{Accounts: pod1LocalDir{inner: dir}, LMTPSecret: secret, AuthServID: "pod1.test"},
		Hostname:  "pod1.test",
		TLSConfig: newTestTLSConfig(t),
	}
	if err := srv.SetLMTPPolicy(smtp.LMTPPolicy{Enabled: true, AuthRequired: true, RequireTLS: true}); err != nil {
		t.Fatal(err)
	}
	srv.AddLMTPListener(ln)
	done := make(chan struct{})
	go func() {
		if serr := srv.Start(); serr != nil && !errors.Is(serr, net.ErrClosed) {
			t.Logf("pod1 lmtp exit: %v", serr)
		}
		close(done)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if serr := srv.Shutdown(ctx); serr != nil {
			t.Logf("pod1 lmtp shutdown: %v", serr)
		}
		if cerr := ln.Close(); cerr != nil && !errors.Is(cerr, net.ErrClosed) {
			t.Logf("ln close: %v", cerr)
		}
		<-done
	})
	return ln.Addr().String()
}

func verifyInboxHasOne(t *testing.T, maildir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	mustNoErr(t, "open pod1 mailbox", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list pod1 inbox", err)
	if len(msgs) != 1 {
		t.Fatalf("pod1 inbox count = %d, want 1", len(msgs))
	}
}
