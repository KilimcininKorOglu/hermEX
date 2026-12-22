package mta

import (
	"errors"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

type fakeTxAccounts struct {
	localDomain string
	mailboxes   map[string]string
	validKey    string
	auth        directory.TransactionalKeyAuth
	used        int
	quotaErr    error
	refunded    int
}

func (f *fakeTxAccounts) Resolve(addr string) (string, bool) {
	p, ok := f.mailboxes[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

func (f *fakeTxAccounts) IsLocalDomain(dom string) (bool, error) {
	return strings.EqualFold(dom, f.localDomain), nil
}

func (f *fakeTxAccounts) AuthenticateTransactionalKey(rawKey string) (directory.TransactionalKeyAuth, bool, error) {
	if rawKey != f.validKey {
		return directory.TransactionalKeyAuth{}, false, nil
	}
	return f.auth, true, nil
}

func (f *fakeTxAccounts) ConsumeTransactionalKeyQuota(_ int64, count int, _ time.Time) (int, bool, error) {
	if f.quotaErr != nil {
		return 0, false, f.quotaErr
	}
	if f.used+count > f.auth.HourlyQuota {
		return max(f.auth.HourlyQuota-f.used, 0), false, nil
	}
	f.used += count
	return f.auth.HourlyQuota - f.used, true, nil
}

func (f *fakeTxAccounts) RefundTransactionalKeyQuota(_ int64, count int, _ time.Time) error {
	f.refunded += count
	f.used = max(f.used-count, 0)
	return nil
}

func TestTransactionalSMTPAuthScopeAnd452Quota(t *testing.T) {
	sp, err := relay.Open(t.TempDir() + "/spool.sqlite3")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := sp.Close(); cErr != nil {
			t.Log(cErr)
		}
	})
	acc := &fakeTxAccounts{
		localDomain: "acme.test",
		mailboxes:   map[string]string{"bob@acme.test": t.TempDir()},
		validKey:    "hxtx_secret_key",
		auth: directory.TransactionalKeyAuth{
			ID:              7,
			Name:            "CI",
			Prefix:          "hxtx_secret_ke",
			ScopeType:       directory.TransactionalScopeDomain,
			ScopeID:         1,
			AllowedDomains:  map[string]bool{"acme.test": true},
			AllowedSenders:  []string{"noreply@acme.test"},
			HourlyQuota:     2,
			DefaultPriority: 5,
		},
	}
	b := &Backend{Accounts: acc, Spool: sp, Outbound: NewOutboundLimiter()}
	b.Outbound.SetEnabled(true)
	b.Outbound.SetLimits(1, time.Hour)

	sessAny, err := b.NewSession("192.0.2.10:5000")
	if err != nil {
		t.Fatal(err)
	}
	sess := sessAny.(*session)

	assertTxSMTPSenderAndQuota(t, sess, acc, sp)
}

func assertTxSMTPSenderAndQuota(t *testing.T, sess *session, acc *fakeTxAccounts, sp *relay.Spool) {
	t.Helper()
	if sess.Auth("other", "hxtx_secret_key") {
		t.Fatal("expected wrong username to fail txkey auth")
	}
	if !sess.Auth("apikey", "hxtx_secret_key") {
		t.Fatal("expected apikey + valid hxtx_ key to succeed")
	}
	if err := sess.Mail("other@acme.test", smtp.MailParams{}); err == nil {
		t.Fatal("expected disallowed sender to fail MAIL FROM")
	}
	if err := sess.Mail("noreply@acme.test", smtp.MailParams{}); err != nil {
		t.Fatalf("allowed sender failed MAIL FROM: %v", err)
	}
	if err := sess.authorizeHeaderFrom([]byte("From: spoof@acme.test\r\n\r\nbody")); err == nil {
		t.Fatal("expected spoofed From header to fail")
	}
	if err := sess.authorizeHeaderFrom([]byte("From: noreply@acme.test\r\n\r\nbody")); err != nil {
		t.Fatalf("allowed From header failed: %v", err)
	}
	assertTxSMTPRcptQuotaAndSend(t, sess, acc, sp)
}

func assertTxSMTPRcptQuotaAndSend(t *testing.T, sess *session, acc *fakeTxAccounts, sp *relay.Spool) {
	t.Helper()
	if err := sess.Rcpt("bob@acme.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("first local recipient failed: %v", err)
	}
	if err := sess.Rcpt("ext1@outside.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("second external recipient failed: %v", err)
	}
	err := sess.Rcpt("ext2@outside.test", smtp.RcptParams{})
	var te *smtp.TempError
	if !errors.As(err, &te) || te.Code != 452 || !strings.HasPrefix(te.Message, "4.7.4") {
		t.Fatalf("expected 452 4.7.4 TempError on quota exceed, got %#v", err)
	}
	if got := sess.transactionalQueuePriority([]byte("Subject: hi\r\n\r\nbody")); got != 5 {
		t.Fatalf("expected default priority 5, got %d", got)
	}
	raw := []byte("From: noreply@acme.test\r\nTo: ext@outside.test\r\nSubject: ok\r\n\r\nhi")
	unres, err := SendTransactional(acc, sp, "noreply@acme.test", []string{"ext@outside.test"}, raw, time.Now(), TransactionalSendOptions{Priority: 7, PrioritySet: true})
	if err != nil || len(unres) != 0 {
		t.Fatalf("SendTransactional failed: unres=%v err=%v", unres, err)
	}
}
