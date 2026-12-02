package mta

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/journal"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

type journalTestAccounts struct {
	*trTestAccounts
	lists    map[string][]string
	forwards map[string]directory.ForwardInfo
}

func (a *journalTestAccounts) ExpandMList(listAddr, from string) ([]string, directory.MListResult, error) {
	if members, ok := a.lists[strings.ToLower(strings.TrimSpace(listAddr))]; ok {
		return members, directory.MListOK, nil
	}
	return nil, directory.MListNone, nil
}

func (a *journalTestAccounts) GetForward(username string) (directory.ForwardInfo, bool, error) {
	fi, ok := a.forwards[strings.ToLower(strings.TrimSpace(username))]
	return fi, ok, nil
}

type fakeJournalDir struct {
	domains map[string]struct{ domID, orgID int64 }
	rules   []directory.JournalRule
	err     error
}

func (f *fakeJournalDir) ListActiveJournalRules() ([]directory.JournalRule, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]directory.JournalRule, 0, len(f.rules))
	for i := range f.rules {
		if f.rules[i].Enabled {
			out = append(out, f.rules[i])
		}
	}
	return out, nil
}

func (f *fakeJournalDir) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	d, ok := f.domains[strings.ToLower(strings.TrimSpace(domain))]
	return d.domID, d.orgID, ok, nil
}

func readInboxEML(t *testing.T, maildir string) [][]byte {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	if errors.Is(err, objectstore.ErrNotProvisioned) {
		return nil
	}
	mustNoErr(t, "open mailbox", err)
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	mustNoErr(t, "list inbox", err)
	out := make([][]byte, 0, len(msgs))
	for i := range msgs {
		eml, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), msgs[i].UID)
		mustNoErr(t, "read eml", err)
		out = append(out, eml)
	}
	return out
}

func TestSessionJournalingStripsSpoofAndAttributesExpansionAndForward(t *testing.T) {
	tmp := t.TempDir()
	accs := &journalTestAccounts{
		trTestAccounts: &trTestAccounts{
			localDomains: map[string]struct{ domID, orgID int64 }{
				"acme.test": {domID: 1, orgID: 10},
			},
			mailboxes: map[string]string{
				"alice@acme.test":   filepath.Join(tmp, "alice"),
				"bob@acme.test":     filepath.Join(tmp, "bob"),
				"carol@acme.test":   filepath.Join(tmp, "carol"),
				"archive@acme.test": filepath.Join(tmp, "archive"),
			},
		},
		lists: map[string][]string{
			"eng@acme.test": {"carol@acme.test"},
		},
		forwards: map[string]directory.ForwardInfo{
			"alice@acme.test": {Type: directory.ForwardCC, Destination: "bob@acme.test"},
		},
	}
	jDir := &fakeJournalDir{
		domains: accs.localDomains,
		rules: []directory.JournalRule{
			{
				ID: 1, Name: "Domain Archive", ScopeType: directory.RuleScopeDomain, ScopeID: 1,
				Enabled: true, JournalEmail: "archive@acme.test", JournalScope: directory.JournalScopeAll,
			},
		},
	}
	EnableJournaling(jDir, "mail.acme.test", nil)
	t.Cleanup(func() { EnableJournaling(nil, "", nil) })

	sp, err := relay.Open(filepath.Join(tmp, "relay.sqlite3"))
	mustNoErr(t, "open spool", err)
	defer mustClose(t, sp)

	// Session 1: unauthenticated SMTP with forged journal marker to list eng@ + user alice@.
	s1 := &session{accounts: accs, spool: sp}
	mustNoErr(t, "mail from", s1.Mail("ext@partner.example", smtp.MailParams{}))
	mustNoErr(t, "rcpt list", s1.Rcpt("eng@acme.test", smtp.RcptParams{}))
	mustNoErr(t, "rcpt forward owner", s1.Rcpt("alice@acme.test", smtp.RcptParams{}))

	spoofedRaw := []byte("From: ext@partner.example\r\n" +
		"To: eng@acme.test, alice@acme.test\r\n" +
		"Subject: Quarterly Memo\r\n" +
		"X-HermEX-Journal-Report: 1\r\n\r\n" +
		"Confidential memo.\r\n")
	mustNoErr(t, "session Data", s1.Data(bytes.NewReader(spoofedRaw)))

	// Forged journal header was stripped before delivery to carol@, alice@, bob@.
	carolEMLs := readInboxEML(t, accs.mailboxes["carol@acme.test"])
	wantEq(t, "carol deliveries", len(carolEMLs), 1)
	if journal.IsJournalReport(carolEMLs[0]) {
		t.Fatalf("carol copy kept forged journal header:\n%s", carolEMLs[0])
	}
	wantEq(t, "alice deliveries", len(readInboxEML(t, accs.mailboxes["alice@acme.test"])), 1)
	wantEq(t, "bob forwarded deliveries", len(readInboxEML(t, accs.mailboxes["bob@acme.test"])), 1)

	archiveEMLs := readInboxEML(t, accs.mailboxes["archive@acme.test"])
	wantEq(t, "journal archive deliveries", len(archiveEMLs), 1)
	if !journal.IsJournalReport(archiveEMLs[0]) {
		t.Fatalf("archived message is not marked as MS-XJRNL report")
	}
	if !bytes.Contains(archiveEMLs[0], []byte("Expanded: eng@acme.test")) {
		t.Errorf("journal report missing Expanded attribution:\n%s", archiveEMLs[0])
	}
	if !bytes.Contains(archiveEMLs[0], []byte("Forwarded: alice@acme.test")) {
		t.Errorf("journal report missing Forwarded attribution:\n%s", archiveEMLs[0])
	}

	// Loop guard A: message addressed to archive@acme.test itself is skipped.
	sSelf := &session{accounts: accs, spool: sp}
	mustNoErr(t, "mail from self", sSelf.Mail("ext@partner.example", smtp.MailParams{}))
	mustNoErr(t, "rcpt archive", sSelf.Rcpt("archive@acme.test", smtp.RcptParams{}))
	mustNoErr(t, "data self", sSelf.Data(bytes.NewReader([]byte("From: ext@partner.example\r\nTo: archive@acme.test\r\nSubject: Direct\r\n\r\nhi\r\n"))))
	wantEq(t, "archive holds direct mail without re-journaling", len(readInboxEML(t, accs.mailboxes["archive@acme.test"])), 2)

	// Loop guard B: authenticated submission carrying X-HermEX-Journal-Report does not re-journal.
	sLoop := &session{accounts: accs, spool: sp, authUser: "alice@acme.test"}
	mustNoErr(t, "mail from loop", sLoop.Mail("alice@acme.test", smtp.MailParams{}))
	mustNoErr(t, "rcpt bob", sLoop.Rcpt("bob@acme.test", smtp.RcptParams{}))
	mustNoErr(t, "data loop", sLoop.Data(bytes.NewReader([]byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Forwarded Report\r\nX-HermEX-Journal-Report: 1\r\n\r\nreport\r\n"))))
	wantEq(t, "archive still 2 after authenticated journal report", len(readInboxEML(t, accs.mailboxes["archive@acme.test"])), 2)
}

func TestDeliverAndRelayAndFetchmailJournalingWithFailOpen(t *testing.T) {
	tmp := t.TempDir()
	accs := &journalTestAccounts{
		trTestAccounts: &trTestAccounts{
			localDomains: map[string]struct{ domID, orgID int64 }{
				"acme.test": {domID: 1, orgID: 10},
			},
			mailboxes: map[string]string{
				"alice@acme.test":   filepath.Join(tmp, "alice"),
				"bob@acme.test":     filepath.Join(tmp, "bob"),
				"archive@acme.test": filepath.Join(tmp, "archive"),
			},
		},
	}
	jDir := &fakeJournalDir{
		domains: accs.localDomains,
		rules: []directory.JournalRule{
			{
				ID: 1, Name: "All Local", ScopeType: directory.RuleScopeGlobal,
				Enabled: true, JournalEmail: "archive@acme.test", JournalScope: directory.JournalScopeAll,
			},
			{
				ID: 2, Name: "External Archive", ScopeType: directory.RuleScopeGlobal,
				Enabled: true, JournalEmail: "vault@siem.example", JournalScope: directory.JournalScopeExternal,
			},
		},
	}
	EnableJournaling(jDir, "mail.acme.test", nil)
	t.Cleanup(func() { EnableJournaling(nil, "", nil) })

	sp, err := relay.Open(filepath.Join(tmp, "relay.sqlite3"))
	mustNoErr(t, "open spool", err)
	defer mustClose(t, sp)

	raw := []byte("From: alice@acme.test\r\nTo: bob@acme.test\r\nSubject: Submission Bcc Test\r\n\r\nhi\r\n")
	unres, err := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"bob@acme.test", "ext@outside.example"}, raw, time.Now())
	mustNoErr(t, "DeliverAndRelay", err)
	wantEq(t, "unresolved count", len(unres), 0)

	archiveEMLs := readInboxEML(t, accs.mailboxes["archive@acme.test"])
	wantEq(t, "local archive count", len(archiveEMLs), 1)
	if !bytes.Contains(archiveEMLs[0], []byte("Bcc: ext@outside.example")) {
		t.Errorf("journal report missing Bcc attribution:\n%s", archiveEMLs[0])
	}

	spooled, err := sp.List()
	mustNoErr(t, "list spool", err)
	foundExternalArchive := false
	for i := range spooled {
		if spooled[i].Recipient == "vault@siem.example" {
			foundExternalArchive = true
		}
	}
	wantEq(t, "external journal queued to spool", foundExternalArchive, true)

	// Fetchmail intake triggers journaling and strips forged marker.
	fetchedRaw := []byte("From: ext@outside.example\r\nTo: alice@acme.test\r\nSubject: Fetched\r\nX-HermEX-Journal-Report: 1\r\n\r\nbody\r\n")
	cleaned, handled := ApplyFetchedTransportRules(accs, "alice@acme.test", fetchedRaw, time.Now())
	wantEq(t, "fetched handled", handled, false)
	if journal.IsJournalReport(cleaned) {
		t.Fatalf("fetched copy retained forged marker")
	}
	wantEq(t, "archive count after fetchmail", len(readInboxEML(t, accs.mailboxes["archive@acme.test"])), 2)

	// DB fault in JournalDirectory must fail open so normal delivery still succeeds.
	jDir.err = errors.New("simulated directory outage")
	subUnres, subErr := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"bob@acme.test"}, raw, time.Now())
	mustNoErr(t, "fail-open DeliverAndRelay", subErr)
	wantEq(t, "fail-open unresolved", len(subUnres), 0)
	wantEq(t, "bob received fail-open message", len(readInboxEML(t, accs.mailboxes["bob@acme.test"])), 2)
}
