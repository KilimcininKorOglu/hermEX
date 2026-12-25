package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
)

type fakeOrgQuotaAccounts struct {
	directory.StaticAccounts
	overStorage bool
	dailyLimit  int
	dailyUsed   int
}

func (f *fakeOrgQuotaAccounts) IsOrgOverStorageLimit(_ string) (bool, error) {
	return f.overStorage, nil
}

func (f *fakeOrgQuotaAccounts) TryConsumeOrgDailySend(_ string, externalCount int, _ time.Time) error {
	if f.dailyLimit > 0 && f.dailyUsed+externalCount > f.dailyLimit {
		return directory.ErrOrgDailySendLimit
	}
	f.dailyUsed += externalCount
	return nil
}

func (f *fakeOrgQuotaAccounts) RefundOrgDailySend(_ string, externalCount int, _ time.Time) error {
	f.dailyUsed = max(0, f.dailyUsed-externalCount)
	return nil
}

func TestDeliverAndRelayEnforcesOrgDailySendAndStorage(t *testing.T) {
	acc := &fakeOrgQuotaAccounts{
		StaticAccounts: directory.StaticAccounts{
			"alice@org.test": {Password: "pw", MailboxPath: t.TempDir()},
		},
		dailyLimit: 2,
	}
	sp, err := relay.Open(t.TempDir() + "/relay.db")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cerr := sp.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	}()
	raw := []byte("From: alice@org.test\r\nSubject: Hi\r\n\r\nbody\r\n")
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	// Internal recipient does not consume daily external quota.
	if _, err := DeliverAndRelay(acc, sp, "alice@org.test", []string{"alice@org.test"}, raw, now); err != nil {
		t.Fatalf("internal send failed: %v", err)
	}
	if acc.dailyUsed != 0 {
		t.Fatalf("internal send consumed daily quota: %d", acc.dailyUsed)
	}

	// First 2 external sends succeed via DeliverAndRelay and SendTransactional.
	if _, err := DeliverAndRelay(acc, sp, "alice@org.test", []string{"ext1@far.test"}, raw, now); err != nil {
		t.Fatalf("first external send failed: %v", err)
	}
	if _, err := SendTransactional(acc, sp, "noreply@org.test", []string{"ext2@far.test"}, raw, now, TransactionalSendOptions{}); err != nil {
		t.Fatalf("transactional send failed: %v", err)
	}
	if _, err := SendTransactional(acc, sp, "noreply@org.test", []string{"ext3@far.test"}, raw, now, TransactionalSendOptions{}); !IsOrgDailySendLimit(err) {
		t.Fatalf("3rd external send err = %v, want IsOrgDailySendLimit", err)
	}

	// Snapshot storage cap refuses normal submission.
	acc.overStorage = true
	if _, err := DeliverAndRelay(acc, sp, "alice@org.test", []string{"alice@org.test"}, raw, now); !IsOrgStorageExceeded(err) {
		t.Fatalf("over storage send err = %v, want IsOrgStorageExceeded", err)
	}
}
