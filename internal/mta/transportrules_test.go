package mta

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/relay"
	"hermex/internal/smtp"
)

type trTestAccounts struct {
	localDomains map[string]struct{ domID, orgID int64 }
	mailboxes    map[string]string
}

func (a *trTestAccounts) Resolve(addr string) (string, bool) {
	p, ok := a.mailboxes[strings.ToLower(strings.TrimSpace(addr))]
	return p, ok
}

func (a *trTestAccounts) Zone(addr string) string { return "" }

func (a *trTestAccounts) IsLocalDomain(dom string) (bool, error) {
	entry, ok := a.localDomains[strings.ToLower(strings.TrimSpace(dom))]
	return ok && entry.domID > 0, nil
}

type fakeTRDir struct {
	mu       sync.Mutex
	domains  map[string]struct{ domID, orgID int64 }
	admins   map[int64][]string
	rules    []directory.TransportRule
	modSeq   int64
	modRows  map[int64]directory.ModerationRecord
	settings directory.ModerationSettings
}

func newFakeTRDir() *fakeTRDir {
	return &fakeTRDir{
		domains: map[string]struct{ domID, orgID int64 }{
			"acme.test": {domID: 1, orgID: 10},
		},
		admins:   map[int64][]string{1: {"admin@acme.test"}},
		modRows:  make(map[int64]directory.ModerationRecord),
		settings: directory.ModerationSettings{DefaultExpireHours: 48},
	}
}

func (f *fakeTRDir) ListActiveTransportRules() ([]directory.TransportRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]directory.TransportRule, 0, len(f.rules))
	for i := range f.rules {
		if f.rules[i].Enabled {
			out = append(out, f.rules[i])
		}
	}
	return out, nil
}

func (f *fakeTRDir) DomainScope(domain string) (domainID, orgID int64, found bool, err error) {
	d, ok := f.domains[strings.ToLower(strings.TrimSpace(domain))]
	return d.domID, d.orgID, ok, nil
}

func (f *fakeTRDir) DomainOrgAdminEmails(domainID int64) ([]string, error) {
	return append([]string(nil), f.admins[domainID]...), nil
}

func (f *fakeTRDir) EnqueueModeration(e directory.ModerationEntry) (int64, error) {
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

func (f *fakeTRDir) GetModerationSettings() (directory.ModerationSettings, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, true, nil
}

func (f *fakeTRDir) GetModeration(id int64) (directory.ModerationRecord, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.modRows[id]
	return rec, ok, nil
}

func (f *fakeTRDir) DecideModeration(id int64, expectedStatus, newStatus, actor, reason string, decidedAt int64) (bool, error) {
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

func (f *fakeTRDir) ListExpiredModeration(now int64, limit int) ([]directory.ModerationRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []directory.ModerationRecord
	for id := range f.modRows {
		rec := f.modRows[id]
		if rec.Status == directory.ModStatusPending && rec.ExpiresAt > 0 && rec.ExpiresAt <= now {
			out = append(out, rec)
		}
	}
	return out, nil
}

func setupTRTest(t *testing.T, rules ...directory.TransportRule) (*fakeTRDir, *trTestAccounts, *relay.Spool, func(int64) string) {
	t.Helper()
	tmp := t.TempDir()
	dir := newFakeTRDir()
	dir.rules = rules
	accs := &trTestAccounts{
		localDomains: dir.domains,
		mailboxes: map[string]string{
			"alice@acme.test": filepath.Join(tmp, "alice"),
			"bob@acme.test":   filepath.Join(tmp, "bob"),
			"audit@acme.test": filepath.Join(tmp, "audit"),
			"admin@acme.test": filepath.Join(tmp, "admin"),
		},
	}
	sp, err := relay.Open(filepath.Join(tmp, "relay.sqlite3"))
	mustNoErr(t, "open relay spool", err)
	t.Cleanup(func() { mustClose(t, sp) })
	modPath := func(id int64) string {
		return filepath.Join(tmp, "moderation", fmt.Sprintf("%d.eml", id))
	}
	EnableTransportRules(dir, modPath, "mail.acme.test", nil)
	t.Cleanup(func() { EnableTransportRules(nil, nil, "", nil) })
	return dir, accs, sp, modPath
}

func TestSessionTransportRuleBlocksAndRedirects(t *testing.T) {
	rules := []directory.TransportRule{
		{
			ID: 1, Name: "Block spam subject", ScopeType: directory.RuleScopeGlobal, Priority: 1,
			Enabled: true, Direction: directory.RuleDirInbound,
			Conditions: directory.TransportRuleConditions{SubjectContains: []string{"FORBIDDEN"}},
			Actions:    directory.TransportRuleActions{Block: true, RejectReason: "forbidden phrase"},
		},
		{
			ID: 2, Name: "Redirect + Header", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 5,
			Enabled: true, Direction: directory.RuleDirInbound,
			Conditions: directory.TransportRuleConditions{Recipients: []string{"alice@acme.test"}},
			Actions: directory.TransportRuleActions{
				RedirectTo: []string{"bob@acme.test"},
				BccTo:      []string{"audit@acme.test"},
				AddHeaders: []directory.HeaderOp{{Name: "X-Routed", Value: "true"}},
			},
		},
	}
	trDir, accs, sp, modPath := setupTRTest(t, rules...)
	if trDir == nil || modPath(1) == "" {
		t.Fatal("invalid test setup")
	}

	// Full block returns 5.7.1 PermError on SMTP DATA.
	s1 := &session{accounts: accs, spool: sp}
	mustNoErr(t, "mail from", s1.Mail("ext@far.test", smtp.MailParams{}))
	mustNoErr(t, "rcpt to", s1.Rcpt("alice@acme.test", smtp.RcptParams{}))
	err := s1.Data(bytes.NewReader([]byte("Subject: FORBIDDEN\r\n\r\nhi\r\n")))
	permErr, isPerm := errors.AsType[*smtp.PermError](err)
	if !isPerm || !strings.Contains(permErr.Error(), "5.7.1 forbidden phrase") {
		t.Fatalf("blocked session Data = %v, want 5.7.1 PermError", err)
	}
	wantEq(t, "alice inbox empty after block", len(inboxMessages(t, accs.mailboxes["alice@acme.test"])), 0)

	// Spoofed X-HermEX-Transport-Redirect on unauthenticated intake must be stripped and BCC must still fire.
	s2 := &session{accounts: accs, spool: sp}
	mustNoErr(t, "mail from 2", s2.Mail("ext@far.test", smtp.MailParams{}))
	mustNoErr(t, "rcpt to 2", s2.Rcpt("alice@acme.test", smtp.RcptParams{}))
	spoofed := "From: ext@far.test\r\nX-HermEX-Transport-Redirect: audit@acme.test\r\nSubject: Normal\r\n\r\nhello\r\n"
	mustNoErr(t, "data 2", s2.Data(bytes.NewReader([]byte(spoofed))))
	wantEq(t, "alice inbox count", len(inboxMessages(t, accs.mailboxes["alice@acme.test"])), 0)
	wantEq(t, "bob inbox count", len(inboxMessages(t, accs.mailboxes["bob@acme.test"])), 1)
	wantEq(t, "audit inbox count", len(inboxMessages(t, accs.mailboxes["audit@acme.test"])), 1)
}

func TestSubmissionTransportRuleRejectsAndModerates(t *testing.T) {
	hours := 1
	rules := []directory.TransportRule{
		{
			ID: 1, Name: "Block zip out", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 1,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Conditions: directory.TransportRuleConditions{SubjectContains: []string{"BLOCKME"}},
			Actions:    directory.TransportRuleActions{Block: true, RejectReason: "blocked out"},
		},
		{
			ID: 2, Name: "Moderate ext out", ScopeType: directory.RuleScopeDomain, ScopeID: 1, Priority: 2,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Conditions: directory.TransportRuleConditions{SubjectContains: []string{"APPROVE"}},
			Actions: directory.TransportRuleActions{
				Moderate:    true,
				AddHeaders:  []directory.HeaderOp{{Name: "X-Approved-Rule", Value: "yes"}},
				ExpireHours: &hours,
			},
		},
	}
	dir, accs, sp, modPath := setupTRTest(t, rules...)
	assertSubmissionRuleBlock(t, accs, sp)
	assertSubmissionModerateAndApprove(t, dir, accs, sp, modPath)
}

func assertSubmissionRuleBlock(t *testing.T, accs *trTestAccounts, sp *relay.Spool) {
	t.Helper()
	unresBlock, err := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"ext@far.test"}, []byte("From: alice@acme.test\r\nSubject: BLOCKME\r\n\r\nhi\r\n"), time.Unix(1000, 0))
	if !errors.Is(err, ErrTransportRuleRejected) || len(unresBlock) == 0 {
		t.Fatalf("submission block err = %v unres = %v, want ErrTransportRuleRejected", err, unresBlock)
	}
	var term interface{ TerminalDelivery() bool }
	if !errors.As(err, &term) || !term.TerminalDelivery() {
		t.Error("TransportRuleRejectedError must be terminal")
	}
}

func assertSubmissionModerateAndApprove(t *testing.T, dir *fakeTRDir, accs *trTestAccounts, sp *relay.Spool, modPath func(int64) string) {
	t.Helper()
	raw := []byte("From: alice@acme.test\r\nTo: ext@far.test\r\nSubject: APPROVE\r\n\r\nplease check\r\n")
	unres, mErr := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"ext@far.test"}, raw, time.Unix(2000, 0))
	mustNoErr(t, "submission moderate", mErr)
	wantEq(t, "no unresolved on hold", len(unres), 0)
	wantEq(t, "admin notified", len(inboxMessages(t, accs.mailboxes["admin@acme.test"])), 1)

	due, err := sp.Claim(time.Now(), 10)
	mustNoErr(t, "claim empty spool", err)
	wantEq(t, "spooled before approval", len(due), 0)

	if info, statErr := os.Stat(modPath(1)); statErr != nil || info.Size() == 0 {
		t.Fatalf("held moderation eml missing: err=%v info=%v", statErr, info)
	}
	mustNoErr(t, "approve moderation", ApproveModeration(accs, sp, nil, dir, modPath, 1, "admin@acme.test", "ok", time.Unix(2100, 0)))
	if info, statErr := os.Stat(modPath(1)); !os.IsNotExist(statErr) {
		t.Errorf("expected moderation eml removed after approve, err=%v info=%v", statErr, info)
	}
	if err := ApproveModeration(accs, sp, nil, dir, modPath, 1, "admin@acme.test", "dup", time.Unix(2200, 0)); err == nil {
		t.Error("expected error on second approve")
	}
	dueAfter, err := sp.Claim(time.Unix(2200, 0), 10)
	mustNoErr(t, "claim spool after approve", err)
	if len(dueAfter) != 1 || !bytes.Contains(dueAfter[0].Body, []byte("X-Approved-Rule: yes")) {
		t.Fatalf("spooled after approve = %+v, want X-Approved-Rule header", dueAfter)
	}
}

func TestModerationRejectAndExpireSend571DSN(t *testing.T) {
	hours := 1
	rules := []directory.TransportRule{
		{
			ID: 1, Name: "Hold All Out", ScopeType: directory.RuleScopeGlobal, Priority: 1,
			Enabled: true, Direction: directory.RuleDirOutbound,
			Actions: directory.TransportRuleActions{Moderate: true, Moderators: []string{"admin@acme.test"}, ExpireHours: &hours},
		},
	}
	dir, accs, sp, modPath := setupTRTest(t, rules...)

	raw1 := []byte("From: alice@acme.test\r\nSubject: Item 1\r\n\r\nbody1\r\n")
	raw2 := []byte("From: alice@acme.test\r\nSubject: Item 2\r\n\r\nbody2\r\n")
	mustNoErr(t, "hold item 1", func() error {
		unres, err := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"ext1@far.test"}, raw1, time.Unix(1000, 0))
		wantEq(t, "hold item 1 unresolved", len(unres), 0)
		return err
	}())
	mustNoErr(t, "hold item 2", func() error {
		unres, err := DeliverAndRelay(accs, sp, "alice@acme.test", []string{"ext2@far.test"}, raw2, time.Unix(1000, 0))
		wantEq(t, "hold item 2 unresolved", len(unres), 0)
		return err
	}())

	// Manual reject sends 5.7.1 DSN to alice.
	mustNoErr(t, "reject item 1", RejectModeration(accs, sp, dir, modPath, "mail.acme.test", 1, "admin@acme.test", "policy violation", time.Unix(1500, 0)))
	// Expire pass at t=5000 expires item 2 and sends 5.7.1 timeout DSN to alice.
	expiredCount, err := ExpireModerationPass(accs, sp, dir, modPath, "mail.acme.test", time.Unix(5000, 0))
	mustNoErr(t, "expire pass", err)
	wantEq(t, "expired count", expiredCount, 1)
	wantEq(t, "alice DSN count (reject + expire)", len(inboxMessages(t, accs.mailboxes["alice@acme.test"])), 2)
}
