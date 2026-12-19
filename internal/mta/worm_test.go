package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/journal"
)

type fakeWORMJournalDir struct {
	policies []directory.WORMPolicy
	enqueued []directory.WORMQueueItem
	hold     bool
}

func (f *fakeWORMJournalDir) ListActiveJournalRules() ([]directory.JournalRule, error) {
	return nil, nil
}

func (f *fakeWORMJournalDir) DomainScope(domain string) (int64, int64, bool, error) {
	if domain == "acme.test" {
		return 1, 10, true, nil
	}
	return 0, 0, false, nil
}

func (f *fakeWORMJournalDir) ListActiveWORMPolicies() ([]directory.WORMPolicy, error) {
	return f.policies, nil
}

func (f *fakeWORMJournalDir) EnqueueWORMItem(in directory.WORMQueueItem) (int64, error) {
	f.enqueued = append(f.enqueued, in)
	return int64(len(f.enqueued)), nil
}

func (f *fakeWORMJournalDir) HasActiveUserLegalHold([]string, int64) (bool, error) {
	return f.hold, nil
}

func TestWORMJournalEnqueueAndLoopGuard(t *testing.T) {
	fake := &fakeWORMJournalDir{
		hold: true,
		policies: []directory.WORMPolicy{
			{ID: 7, TargetID: 3, ScopeType: directory.RuleScopeDomain, ScopeID: 1, Enabled: true, SourceType: directory.WORMSourceJournaling, JournalScope: directory.JournalScopeAll, AutoLegalHold: true},
		},
	}
	cfg := &journalConfig{dir: fake, hostname: "mail.acme.test"}
	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Audit\r\nMessage-ID: <m1@acme.test>\r\n\r\nhi\r\n")
	dispatchWORMJournal(cfg, "alice@acme.test", raw, []journal.JournalRecipient{{Address: "bob@acme.test"}}, time.Now().UTC())
	if len(fake.enqueued) != 1 || !fake.enqueued[0].LegalHold || fake.enqueued[0].TargetID != 3 {
		t.Fatalf("expected 1 enqueued legal-hold item, got %+v", fake.enqueued)
	}
	// Journal report loop guard must suppress re-enqueueing.
	reportRaw := []byte("X-HermEX-Journal-Report: 1\r\nFrom: postmaster@acme.test\r\n\r\nloop\r\n")
	dispatchWORMJournal(cfg, "postmaster@acme.test", reportRaw, []journal.JournalRecipient{{Address: "archive@acme.test"}}, time.Now().UTC())
	if len(fake.enqueued) != 1 {
		t.Fatalf("expected journal report loop guard to skip enqueue, got %d items", len(fake.enqueued))
	}
}
