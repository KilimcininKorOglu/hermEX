package mta

import (
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type fakeMListModDir struct {
	directory.StaticAccounts
	members map[string][]string
	mod     map[string]directory.MListModerationInfo
	tr      *fakeTRDir
}

func (f fakeMListModDir) ExpandMList(listAddr, _ string) ([]string, directory.MListResult, error) {
	m, ok := f.members[listAddr]
	if !ok {
		return nil, directory.MListNone, nil
	}
	return m, directory.MListOK, nil
}

func (f fakeMListModDir) GetMListModeration(listAddr string) (directory.MListModerationInfo, bool, error) {
	info, ok := f.mod[listAddr]
	return info, ok, nil
}

func TestMListModerationHoldsNonModeratorAndAllowsModerator(t *testing.T) {
	aliceDir := t.TempDir()
	bobDir := t.TempDir()
	modDir := t.TempDir()
	trDir := &fakeTRDir{modRows: map[int64]directory.ModerationRecord{}}
	prev := trCtx.Load()
	t.Cleanup(func() { trCtx.Store(prev) })
	EnableTransportRules(trDir, func(int64) string { return modDir + "/mod.eml" }, "hermex.test", nil)

	accs := fakeMListModDir{
		StaticAccounts: directory.StaticAccounts{
			"alice@acme.test": {MailboxPath: aliceDir},
			"bob@acme.test":   {MailboxPath: bobDir},
			"lead@acme.test":  {MailboxPath: t.TempDir()},
		},
		members: map[string][]string{
			"eng@acme.test": {"bob@acme.test"},
		},
		mod: map[string]directory.MListModerationInfo{
			"eng@acme.test": {
				ListID:     7,
				Listname:   "eng@acme.test",
				DomainID:   1,
				Enabled:    true,
				Moderators: []string{"lead@acme.test"},
			},
		},
		tr: trDir,
	}

	raw := []byte("From: alice@acme.test\r\nTo: eng@acme.test\r\nSubject: Hi\r\n\r\nBody\r\n")
	if _, err := DeliverAndRelay(accs, nil, "alice@acme.test", []string{"eng@acme.test"}, raw, time.Now()); err != nil {
		t.Fatalf("DeliverAndRelay non-moderator: %v", err)
	}
	if len(trDir.modRows) != 1 || trDir.modRows[1].RuleName != "mlist:eng@acme.test" {
		t.Fatalf("expected 1 moderation queue entry, got %+v", trDir.modRows)
	}

	bobRaw := []byte("From: lead@acme.test\r\nTo: eng@acme.test\r\nSubject: Approved\r\n\r\nDirect\r\n")
	if _, err := DeliverAndRelay(accs, nil, "lead@acme.test", []string{"eng@acme.test"}, bobRaw, time.Now()); err != nil {
		t.Fatalf("DeliverAndRelay moderator: %v", err)
	}
	if len(trDir.modRows) != 1 {
		t.Fatalf("moderator message must bypass moderation queue, got %d entries", len(trDir.modRows))
	}
	assertInboxHasMessage(t, bobDir)
}

func assertInboxHasMessage(t *testing.T, maildir string) {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store: %v", cErr)
		}
	}()
	total, unread, err := st.CountMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatalf("count inbox: %v", err)
	}
	if total == 0 && unread == 0 {
		t.Fatalf("expected moderator bypass message delivered to bob store")
	}
}
