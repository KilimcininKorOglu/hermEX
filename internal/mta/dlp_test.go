package mta

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

type fakeDLPDir struct {
	mu        sync.Mutex
	rules     []directory.DLPRule
	incidents []directory.DLPIncident
	domains   map[string]struct{ domID, orgID int64 }
	admins    map[int64][]string
	modSeq    int64
	modRows   map[int64]directory.ModerationRecord
}

func newFakeDLPDir() *fakeDLPDir {
	return &fakeDLPDir{
		domains: map[string]struct{ domID, orgID int64 }{
			"acme.test": {domID: 1, orgID: 10},
		},
		admins:  map[int64][]string{1: {"secadmin@acme.test"}},
		modRows: make(map[int64]directory.ModerationRecord),
	}
}

func (f *fakeDLPDir) ListActiveDLPRules() ([]directory.DLPRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.DLPRule
	for i := range f.rules {
		if f.rules[i].Enabled {
			out = append(out, f.rules[i])
		}
	}
	return out, nil
}

func (f *fakeDLPDir) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	d, ok := f.domains[strings.ToLower(strings.TrimSpace(domain))]
	return d.domID, d.orgID, ok, nil
}

func (f *fakeDLPDir) DomainOrgAdminEmails(domainID int64) ([]string, error) {
	return append([]string(nil), f.admins[domainID]...), nil
}

func (f *fakeDLPDir) RecordDLPIncident(inc directory.DLPIncident) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	inc.ID = int64(len(f.incidents) + 1)
	f.incidents = append(f.incidents, inc)
	return inc.ID, nil
}

func (f *fakeDLPDir) EnqueueModeration(e directory.ModerationEntry) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.modSeq++
	id := f.modSeq
	f.modRows[id] = directory.ModerationRecord{
		ID:              id,
		ModerationEntry: e,
		Status:          directory.ModStatusPending,
	}
	return id, nil
}

func (f *fakeDLPDir) GetModerationSettings() (directory.ModerationSettings, bool, error) {
	return directory.ModerationSettings{DefaultExpireHours: 48}, true, nil
}

func (f *fakeDLPDir) DecideModeration(id int64, expectedStatus, newStatus, actor, reason string, decidedAt int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.modRows[id]
	if !ok || rec.Status != expectedStatus {
		return false, nil
	}
	rec.Status = newStatus
	rec.DecisionBy = actor
	rec.DecisionReason = reason
	rec.DecidedAt = decidedAt
	f.modRows[id] = rec
	return true, nil
}

func TestSubmissionDLPEnforcementActionsAndMasking(t *testing.T) {
	tmp := t.TempDir()
	aliceDir := filepath.Join(tmp, "alice")
	secDir := filepath.Join(tmp, "secadmin")
	openMustStore(t, aliceDir)
	openMustStore(t, secDir)

	spool, err := relay.Open(filepath.Join(tmp, "spool"))
	if err != nil {
		t.Fatalf("open spool: %v", err)
	}
	defer mustClose(t, spool)

	accounts := &trTestAccounts{
		localDomains: map[string]struct{ domID, orgID int64 }{"acme.test": {domID: 1, orgID: 10}},
		mailboxes: map[string]string{
			"alice@acme.test":    aliceDir,
			"secadmin@acme.test": secDir,
		},
	}

	dlpDir := newFakeDLPDir()
	dlpDir.rules = []directory.DLPRule{
		{
			ID:           1,
			Name:         "PCI Block",
			ScopeType:    directory.RuleScopeGlobal,
			Priority:     10,
			Enabled:      true,
			Direction:    directory.RuleDirOutbound,
			Detectors:    directory.DLPDetectors{Builtin: []string{directory.DLPDetectorCreditCard}},
			Action:       directory.DLPActionBlock,
			RejectReason: "PCI card data forbidden externally",
			PolicyTip:    "Remove PAN digits before sending externally",
			NotifyAdmins: true,
		},
	}

	modPath := func(id int64) string { return filepath.Join(tmp, "mod", fmt.Sprintf("%d.eml", id)) }
	EnableDLP(dlpDir, modPath, "mail.acme.test", nil)
	t.Cleanup(func() { EnableDLP(nil, nil, "", nil) })

	now := time.Now()
	assertSubmissionDLPBlock(t, accounts, spool, dlpDir, secDir, now)
	assertSubmissionDLPWarnAndOverride(t, accounts, spool, dlpDir, aliceDir, now)
	assertSubmissionDLPModerate(t, accounts, spool, dlpDir, now)
}

func assertSubmissionDLPBlock(t *testing.T, accounts *trTestAccounts, spool *relay.Spool, dlpDir *fakeDLPDir, secDir string, now time.Time) {
	t.Helper()
	cardNum := "4111111111111111"
	cardRaw := []byte("From: alice@acme.test\r\nTo: ext@partner.test\r\nSubject: Billing\r\n\r\nCard: " + cardNum + "\r\n")
	unresBlk, keep, err := SendAndRelayWithDLP(accounts, spool, "alice@acme.test", []string{"ext@partner.test"}, cardRaw, now, DLPSendOptions{
		Override: true, OverrideReason: "Should not bypass block",
	})
	if err == nil || !errors.Is(err, ErrDLPBlocked) || len(unresBlk) == 0 || !keep {
		t.Fatalf("expected ErrDLPBlocked with keep=true, got unres=%v keep=%v err=%v", unresBlk, keep, err)
	}
	queued, qErr := spool.List()
	if qErr != nil || len(queued) != 0 {
		t.Fatalf("blocked message must not be spooled (len=%d err=%v)", len(queued), qErr)
	}
	if len(dlpDir.incidents) != 1 || dlpDir.incidents[0].Action != directory.DLPActionBlock {
		t.Fatalf("expected 1 block incident, got %+v", dlpDir.incidents)
	}
	if strings.Contains(dlpDir.incidents[0].Matches[0].MaskedPreview, cardNum) {
		t.Fatalf("raw card number must not appear in incident")
	}
	assertNoRawSecretInInbox(t, secDir, cardNum)
}

func assertSubmissionDLPWarnAndOverride(t *testing.T, accounts *trTestAccounts, spool *relay.Spool, dlpDir *fakeDLPDir, aliceDir string, now time.Time) {
	t.Helper()
	ibanNum := "TR330006100519786457841326"
	dlpDir.rules = []directory.DLPRule{
		{
			ID: 2, Name: "IBAN Policy", ScopeType: directory.RuleScopeGlobal, Priority: 10, Enabled: true,
			Direction: directory.RuleDirOutbound, Detectors: directory.DLPDetectors{Builtin: []string{directory.DLPDetectorIBAN}},
			Action: directory.DLPActionWarn, AllowOverride: true, NotifyAdmins: true,
		},
	}
	ibanRaw := []byte("From: alice@acme.test\r\nTo: ext@partner.test\r\nSubject: Wire\r\n\r\nIBAN: " + ibanNum + "\r\n")
	unres, keepWarn, err := SendAndRelayWithDLP(accounts, spool, "alice@acme.test", []string{"ext@partner.test"}, ibanRaw, now, DLPSendOptions{})
	if err != nil || len(unres) != 0 || !keepWarn {
		t.Fatalf("expected warn delivery ok, got unres=%v keep=%v err=%v", unres, keepWarn, err)
	}
	assertNoRawSecretInInbox(t, aliceDir, ibanNum)
	assertStampedSpoolItem(t, spool, now)
	unresOv, keepOv, err := SendAndRelayWithDLP(accounts, spool, "alice@acme.test", []string{"ext@partner.test"}, ibanRaw, now.Add(time.Second), DLPSendOptions{
		Override: true, OverrideReason: "Vendor settlement verified",
	})
	if err != nil || len(unresOv) != 0 || !keepOv {
		t.Fatalf("override delivery failed: unres=%v keep=%v err=%v", unresOv, keepOv, err)
	}
	if len(dlpDir.incidents) < 3 || dlpDir.incidents[len(dlpDir.incidents)-1].Action != directory.DLPActionOverride {
		t.Fatalf("expected override incident recorded, got %+v", dlpDir.incidents)
	}
}

func assertStampedSpoolItem(t *testing.T, spool *relay.Spool, now time.Time) {
	t.Helper()
	due, cErr := spool.Claim(now, 10)
	if cErr != nil || len(due) != 1 || !bytes.Contains(due[0].Body, []byte(dlp.AlertHeaderName+": ")) {
		t.Fatalf("expected stamped relay message, got len=%d err=%v", len(due), cErr)
	}
}

func assertSubmissionDLPModerate(t *testing.T, accounts *trTestAccounts, spool *relay.Spool, dlpDir *fakeDLPDir, now time.Time) {
	t.Helper()
	dlpDir.rules = []directory.DLPRule{
		{
			ID: 3, Name: "IBAN Approval", ScopeType: directory.RuleScopeGlobal, Priority: 10, Enabled: true,
			Direction: directory.RuleDirOutbound, Detectors: directory.DLPDetectors{Builtin: []string{directory.DLPDetectorIBAN}},
			Action: directory.DLPActionModerate, Moderators: []string{"secadmin@acme.test"},
		},
	}
	ibanRaw := []byte("From: alice@acme.test\r\nTo: ext@partner.test\r\nSubject: Wire\r\n\r\nIBAN: TR330006100519786457841326\r\n")
	queuedBefore, err := spool.List()
	mustNoErr(t, "list spool before moderate", err)
	unresMod, keepMod, err := SendAndRelayWithDLP(accounts, spool, "alice@acme.test", []string{"ext@partner.test"}, ibanRaw, now.Add(2*time.Second), DLPSendOptions{})
	if err != nil || len(unresMod) != 0 || !keepMod {
		t.Fatalf("expected held moderation result, got unres=%v keep=%v err=%v", unresMod, keepMod, err)
	}
	queuedAfter, err := spool.List()
	mustNoErr(t, "list spool after moderate", err)
	if len(queuedAfter) != len(queuedBefore) || len(dlpDir.modRows) != 1 {
		t.Fatalf("moderated DLP state mismatch: spoolBefore=%d spoolAfter=%d modRows=%d", len(queuedBefore), len(queuedAfter), len(dlpDir.modRows))
	}
}

func TestSessionDLPBlocksSMTPAndStripsForgedHeaders(t *testing.T) {
	tmp := t.TempDir()
	aliceDir := filepath.Join(tmp, "alice")
	openMustStore(t, aliceDir)
	accounts := &trTestAccounts{
		localDomains: map[string]struct{ domID, orgID int64 }{"acme.test": {domID: 1, orgID: 10}},
		mailboxes:    map[string]string{"alice@acme.test": aliceDir},
	}
	dlpDir := newFakeDLPDir()
	dlpDir.rules = []directory.DLPRule{
		{
			ID:           10,
			Name:         "Block TCKN Any",
			ScopeType:    directory.RuleScopeGlobal,
			Priority:     10,
			Enabled:      true,
			Direction:    directory.RuleDirAny,
			Detectors:    directory.DLPDetectors{Builtin: []string{directory.DLPDetectorTRTCKN}},
			Action:       directory.DLPActionBlock,
			RejectReason: "TCKN blocked",
		},
	}
	EnableDLP(dlpDir, nil, "mail.acme.test", nil)
	t.Cleanup(func() { EnableDLP(nil, nil, "", nil) })

	sess := &session{
		accounts: accounts,
		from:     "ext@foreign.test",
		targets:  []target{{addr: "alice@acme.test", path: aliceDir}},
	}
	msg := "From: ext@foreign.test\r\n" + dlp.AlertHeaderName + ": Forged\r\nSubject: ID\r\n\r\n10000000146\r\n"
	err := sess.Data(strings.NewReader(msg))
	if err == nil {
		t.Fatal("expected PermError on SMTP session DLP block")
	}
	if perm, ok := err.(*smtp.PermError); !ok || !strings.Contains(perm.Error(), "5.7.1") {
		t.Fatalf("expected 5.7.1 PermError, got %T: %v", err, err)
	}
}

func openMustStore(t *testing.T, dir string) {
	t.Helper()
	st, err := objectstore.Open(dir)
	if err != nil {
		t.Fatalf("open store %s: %v", dir, err)
	}
	if cErr := st.Close(); cErr != nil {
		t.Fatalf("close store %s: %v", dir, cErr)
	}
}

func assertNoRawSecretInInbox(t *testing.T, maildir, secret string) {
	t.Helper()
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatalf("open store %s: %v", maildir, err)
	}
	defer mustClose(t, st)
	msgs, err := st.ListMessages(int64(mapi.PrivateFIDInbox))
	if err != nil {
		t.Fatalf("list inbox %s: %v", maildir, err)
	}
	if len(msgs) == 0 {
		t.Fatalf("expected notification in %s inbox", maildir)
	}
	raw, err := st.GetMessageRaw(int64(mapi.PrivateFIDInbox), msgs[len(msgs)-1].UID)
	if err != nil {
		t.Fatalf("get notice raw: %v", err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatalf("notice leaked raw secret %q:\n%s", secret, raw)
	}
}
