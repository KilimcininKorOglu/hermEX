package mta

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

type fakeSpamTrapStore struct {
	settings    directory.SpamTrapSettings
	traps       map[string]directory.SpamTrap
	hits        []directory.SpamTrapHit
	blockedIPs  map[string]directory.SpamTrapBlockedIP
	senderRules map[string]string
	localDoms   map[string]bool
	bayesRaw    []byte
	audits      []directory.AuditEvent
	webhooks    []directory.WebhookEvent
	lockBusy    bool
}

func newFakeSpamTrapStore() *fakeSpamTrapStore {
	return &fakeSpamTrapStore{
		settings:    directory.DefaultSpamTrapSettings(),
		traps:       map[string]directory.SpamTrap{},
		blockedIPs:  map[string]directory.SpamTrapBlockedIP{},
		senderRules: map[string]string{},
		localDoms:   map[string]bool{"local.test": true},
	}
}

func (f *fakeSpamTrapStore) GetSpamTrapSettings() (directory.SpamTrapSettings, error) {
	return f.settings, nil
}
func (f *fakeSpamTrapStore) LookupActiveSpamTrap(addr string) (directory.SpamTrap, bool, error) {
	t, ok := f.traps[strings.ToLower(strings.TrimSpace(addr))]
	if !ok || !t.Enabled {
		return directory.SpamTrap{}, false, nil
	}
	return t, true, nil
}
func (f *fakeSpamTrapStore) RecordSpamTrapHit(hit directory.SpamTrapHit) (int64, error) {
	f.hits = append(f.hits, hit)
	return int64(len(f.hits)), nil
}
func (f *fakeSpamTrapStore) HasRecentSpamTrapBodyHash(sha string, since int64) (bool, error) {
	for i := range f.hits {
		if f.hits[i].BodySHA256 == sha && f.hits[i].BayesTrained && f.hits[i].OccurredAt >= since {
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeSpamTrapStore) CountRecentSpamTrapHitsByIP(ip string, since int64) (int, error) {
	cnt := 0
	for i := range f.hits {
		if f.hits[i].RemoteIP == ip && f.hits[i].OccurredAt >= since {
			cnt++
		}
	}
	return cnt, nil
}
func (f *fakeSpamTrapStore) CountRecentSpamTrapHitsBySenderDomain(dom string, since int64) (int, error) {
	cnt := 0
	for i := range f.hits {
		if f.hits[i].SenderDomain == dom && f.hits[i].OccurredAt >= since {
			cnt++
		}
	}
	return cnt, nil
}
func (f *fakeSpamTrapStore) IsSpamTrapIPBlocked(ip string, now int64) (directory.SpamTrapBlockedIP, bool, error) {
	b, ok := f.blockedIPs[ip]
	if !ok || (b.ExpiresAt > 0 && b.ExpiresAt <= now) {
		return directory.SpamTrapBlockedIP{}, false, nil
	}
	return b, true, nil
}
func (f *fakeSpamTrapStore) UpsertSpamTrapBlockedIP(in directory.SpamTrapBlockedIP) error {
	f.blockedIPs[in.IP] = in
	return nil
}
func (f *fakeSpamTrapStore) GetAntispamArtifact(string) ([]byte, directory.AntispamArtifactMeta, bool, error) {
	if len(f.bayesRaw) == 0 {
		return nil, directory.AntispamArtifactMeta{}, false, nil
	}
	return f.bayesRaw, directory.AntispamArtifactMeta{Kind: directory.AntispamArtifactBayesModel, SHA256: "abc"}, true, nil
}
func (f *fakeSpamTrapStore) SaveAntispamArtifact(_ string, body []byte, ts int64) (directory.AntispamArtifactMeta, error) {
	f.bayesRaw = append([]byte(nil), body...)
	return directory.AntispamArtifactMeta{Kind: directory.AntispamArtifactBayesModel, SHA256: "updated", UpdatedAt: ts}, nil
}
func (f *fakeSpamTrapStore) TryLock(context.Context, string) (func(), bool, error) {
	if f.lockBusy {
		return nil, false, nil
	}
	return func() {}, true, nil
}
func (f *fakeSpamTrapStore) SetSenderRule(pattern, action string) error {
	f.senderRules[pattern] = action
	return nil
}
func (f *fakeSpamTrapStore) ListSenderRules() ([]directory.SenderRule, error) {
	var out []directory.SenderRule
	for p, a := range f.senderRules {
		out = append(out, directory.SenderRule{Pattern: p, Action: a})
	}
	return out, nil
}
func (f *fakeSpamTrapStore) IsLocalDomain(dom string) (bool, error) {
	return f.localDoms[strings.ToLower(dom)], nil
}
func (f *fakeSpamTrapStore) RecordAuditEvent(ev directory.AuditEvent) (int64, error) {
	f.audits = append(f.audits, ev)
	return int64(len(f.audits)), nil
}
func (f *fakeSpamTrapStore) EmitWebhookEvent(ev directory.WebhookEvent) {
	f.webhooks = append(f.webhooks, ev)
}
func (f *fakeSpamTrapStore) ListAlertTargets() ([]directory.AlertTarget, error) { return nil, nil }
func (f *fakeSpamTrapStore) InsertAlertEvent(directory.AlertEvent) (int64, error) {
	return 1, nil
}

func TestSpamTrapSinkBayesDedupAndBlocks(t *testing.T) {
	st := newFakeSpamTrapStore()
	st.settings.BlockDomainThreshold = 1
	st.traps["trap@local.test"] = directory.SpamTrap{ID: 1, DomainID: 1, DomainName: "local.test", Address: "trap@local.test", TrapType: directory.SpamTrapTypePristine, Enabled: true}
	scorer := antispam.New(antispam.DefaultWeights, antispam.DefaultThreshold)
	EnableSpamTraps(st, scorer, 0, nil)
	t.Cleanup(func() { EnableSpamTraps(nil, nil, 0, nil) })

	s := &session{accounts: directory.StaticAccounts{}, remoteAddr: "203.0.113.55:2525", scorer: scorer}
	if err := s.Mail("bot@evil.invalid", smtp.MailParams{}); err != nil {
		t.Fatalf("first Mail failed: %v", err)
	}
	if err := s.Rcpt("trap@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt trap failed: %v", err)
	}
	raw := []byte("From: bot@evil.invalid\r\nTo: trap@local.test\r\nSubject: Buy pills now\r\n\r\nBuy cheap lottery pills winner urgent offer today!\r\n")
	if err := s.Data(bytes.NewReader(raw)); err != nil {
		t.Fatalf("pure trap sink must return 250 nil, got: %v", err)
	}
	assertTrapPostEffects(t, st)
	assertTrapDedupAndIPReject(t, st, scorer, raw)
}

func assertTrapPostEffects(t *testing.T, st *fakeSpamTrapStore) {
	t.Helper()
	if len(st.hits) != 1 || !st.hits[0].BayesTrained {
		t.Fatalf("expected 1 Bayes-trained hit, got %+v", st.hits)
	}
	model, err := antispam.LoadBayesModel(bytes.NewReader(st.bayesRaw))
	if err != nil || model.SpamMsgs != st.settings.BayesWeight {
		t.Fatalf("expected spam_msgs=%d, err=%v model=%+v", st.settings.BayesWeight, err, model)
	}
	if _, ok := st.blockedIPs["203.0.113.55"]; !ok {
		t.Fatalf("expected client IP blocked: %+v", st.blockedIPs)
	}
	if st.senderRules["evil.invalid"] != directory.SenderBlock {
		t.Fatalf("expected domain block rule, got %+v", st.senderRules)
	}
	if len(st.audits) < 2 || st.audits[0].Action != "security.spam_trap.hit" {
		t.Fatalf("expected hit + block audit events, got %+v", st.audits)
	}
	if len(st.webhooks) < 2 {
		t.Fatalf("expected hit + block webhooks, got %+v", st.webhooks)
	}
}

func assertTrapDedupAndIPReject(t *testing.T, st *fakeSpamTrapStore, scorer *antispam.Scorer, raw []byte) {
	t.Helper()
	sBlk := &session{accounts: directory.StaticAccounts{}, remoteAddr: "203.0.113.55:2526", scorer: scorer}
	var perm *smtp.PermError
	if err := sBlk.Mail("other@evil.invalid", smtp.MailParams{}); !errors.As(err, &perm) {
		t.Fatalf("expected PermError on blocked IP, got %v", err)
	}
	sDup := &session{accounts: directory.StaticAccounts{}, remoteAddr: "203.0.113.99:2526", scorer: scorer}
	if err := sDup.Mail("bot@gmail.com", smtp.MailParams{}); err != nil {
		t.Fatalf("Mail from gmail failed: %v", err)
	}
	if err := sDup.Rcpt("trap@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt failed: %v", err)
	}
	if err := sDup.Data(bytes.NewReader(raw)); err != nil {
		t.Fatalf("Data failed: %v", err)
	}
	if st.hits[1].BayesTrained || st.hits[1].BayesSkippedReason != "duplicate" {
		t.Fatalf("expected duplicate Bayes skip, got %+v", st.hits[1])
	}
	if st.senderRules["gmail.com"] != "" || st.senderRules["bot@gmail.com"] != directory.SenderBlock {
		t.Fatalf("expected free provider protection (address block only), got %+v", st.senderRules)
	}
}

func TestSpamTrapMixedRecipientsAndReject(t *testing.T) {
	st := newFakeSpamTrapStore()
	st.settings.DropMixedRecipients = false
	st.traps["trap@local.test"] = directory.SpamTrap{ID: 2, DomainID: 1, Address: "trap@local.test", TrapType: directory.SpamTrapTypeRecycled, SMTPAction: directory.SpamTrapActionReject, Enabled: true}
	EnableSpamTraps(st, nil, 0, nil)
	t.Cleanup(func() { EnableSpamTraps(nil, nil, 0, nil) })

	aliceDir := t.TempDir()
	accts := directory.StaticAccounts{"alice@local.test": {MailboxPath: aliceDir}}
	s := &session{accounts: accts, remoteAddr: "198.51.100.77:25"}
	if err := s.Mail("sp@bad.invalid", smtp.MailParams{}); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := s.Rcpt("alice@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt alice: %v", err)
	}
	if err := s.Rcpt("trap@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt trap: %v", err)
	}
	raw := []byte("From: sp@bad.invalid\r\nTo: alice@local.test\r\nSubject: Hi\r\n\r\nshort\r\n")
	if err := s.Data(bytes.NewReader(raw)); err != nil {
		t.Fatalf("mixed recipient with drop_mixed=false must deliver to Junk, got: %v", err)
	}
	if st.hits[0].BayesSkippedReason != "too_short" {
		t.Fatalf("expected too_short skip, got %+v", st.hits[0])
	}
	assertMessageInJunk(t, aliceDir)
	assertPureRejectTrap(t, accts)
}

func assertMessageInJunk(t *testing.T, maildir string) {
	t.Helper()
	store, err := objectstore.OpenExisting(maildir)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := store.ListMessages(int64(mapi.PrivateFIDJunk))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message in Junk for mixed trap, got %d", len(msgs))
	}
}

func assertPureRejectTrap(t *testing.T, accts directory.StaticAccounts) {
	t.Helper()
	s := &session{accounts: accts, remoteAddr: "198.51.100.88:25"}
	if err := s.Mail("sp@bad.invalid", smtp.MailParams{}); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := s.Rcpt("trap@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("Rcpt: %v", err)
	}
	var perm *smtp.PermError
	raw := []byte("From: sp@bad.invalid\r\nTo: trap@local.test\r\nSubject: Reject me\r\n\r\nThis message should be rejected outright.\r\n")
	if err := s.Data(bytes.NewReader(raw)); !errors.As(err, &perm) {
		t.Fatalf("expected PermError on reject trap, got %v", err)
	}
}
