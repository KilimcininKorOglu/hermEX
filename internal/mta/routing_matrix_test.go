package mta

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/smtp"
)

type fakeRoutingMatrixAccounts struct {
	directory.StaticAccounts
	rules      []directory.RecipientRoutingRule
	hits       []directory.RecipientRoutingHit
	routes     map[int64]directory.InboundRoute
	inbQueue   []directory.InboundRouteDelivery
	localDoms  map[string]bool
	inboundAll []directory.InboundRoute
}

func (f *fakeRoutingMatrixAccounts) IsLocalDomain(dom string) (bool, error) {
	return f.localDoms[strings.ToLower(dom)], nil
}

func (f *fakeRoutingMatrixAccounts) ListActiveRecipientRoutingRulesForDomain(dom string) ([]directory.RecipientRoutingRule, error) {
	cands := directory.CandidateParentDomains(dom)
	var out []directory.RecipientRoutingRule
	for i := range f.rules {
		for j := range cands {
			if strings.EqualFold(f.rules[i].DomainName, cands[j]) {
				out = append(out, f.rules[i])
				break
			}
		}
	}
	return out, nil
}

func (f *fakeRoutingMatrixAccounts) RecordRecipientRoutingHit(hit directory.RecipientRoutingHit) (int64, error) {
	f.hits = append(f.hits, hit)
	return int64(len(f.hits)), nil
}

func (f *fakeRoutingMatrixAccounts) GetInboundRoute(id int64) (directory.InboundRoute, bool, error) {
	r, ok := f.routes[id]
	return r, ok, nil
}

func (f *fakeRoutingMatrixAccounts) ListActiveInboundRoutesForDomain(dom string) ([]directory.InboundRoute, error) {
	cands := directory.CandidateParentDomains(dom)
	var out []directory.InboundRoute
	for i := range f.inboundAll {
		for j := range cands {
			if strings.EqualFold(f.inboundAll[i].DomainName, cands[j]) {
				out = append(out, f.inboundAll[i])
				break
			}
		}
	}
	return out, nil
}

func (f *fakeRoutingMatrixAccounts) EnqueueInboundRouteDelivery(d directory.InboundRouteDelivery) (int64, string, error) {
	f.inbQueue = append(f.inbQueue, d)
	return int64(len(f.inbQueue)), d.DeliveryUID, nil
}

func (f *fakeRoutingMatrixAccounts) StoreInboundRouteAttachment(directory.InboundRouteAttachment) error {
	return nil
}

func (f *fakeRoutingMatrixAccounts) InboundAttachmentSigningKey() ([]byte, bool) {
	return []byte("test-signing-key-0123456789abcdef"), true
}

func newRoutingMatrixMTASetup(t *testing.T) (*fakeRoutingMatrixAccounts, string, string) {
	t.Helper()
	teamDir := t.TempDir()
	aliceDir := t.TempDir()
	inbID := int64(7)
	acc := &fakeRoutingMatrixAccounts{
		StaticAccounts: directory.StaticAccounts{
			"team@local.test":  {MailboxPath: teamDir},
			"alice@local.test": {MailboxPath: aliceDir},
		},
		localDoms: map[string]bool{"local.test": true},
		routes: map[int64]directory.InboundRoute{
			inbID: {ID: inbID, DomainID: 1, DomainName: "local.test", Name: "hook", RecipientPattern: "*@*.local.test", TargetURL: "https://example.invalid/hook", Template: directory.InboundTemplateGeneric, Enabled: true},
		},
		rules: []directory.RecipientRoutingRule{
			{ID: 1, DomainID: 1, DomainName: "local.test", Name: "blk", Priority: 10, Enabled: true, DomainMatchMode: directory.RoutingDomainModeWildcardSingle, DomainPattern: "*.local.test", LocalMatchMode: directory.RoutingLocalModeExact, LocalPattern: "blocked", TargetType: directory.RoutingTargetReject, RejectReason: "blocked by policy", StopProcessing: true},
			{ID: 2, DomainID: 1, DomainName: "local.test", Name: "wc-hook", Priority: 15, Enabled: true, DomainMatchMode: directory.RoutingDomainModeWildcardSingle, DomainPattern: "*.local.test", LocalMatchMode: directory.RoutingLocalModeExact, LocalPattern: "hook", TargetType: directory.RoutingTargetInboundWebhook, TargetValue: "hook", TargetInboundRouteID: &inbID, StopProcessing: true},
			{ID: 3, DomainID: 1, DomainName: "local.test", Name: "wc-mbx", Priority: 20, Enabled: true, DomainMatchMode: directory.RoutingDomainModeWildcardSingle, DomainPattern: "*.local.test", LocalMatchMode: directory.RoutingLocalModeAny, LocalPattern: "*", TargetType: directory.RoutingTargetMailbox, TargetValue: "team@local.test", TargetFolder: "Sub/${subdomain}", AddHeadersJSON: `{"X-Sub":"${subdomain}"}`, StopProcessing: true},
		},
	}
	return acc, teamDir, aliceDir
}

func TestRoutingMatrixMTADeliveryFolderRejectAndWebhook(t *testing.T) {
	acc, teamDir, aliceDir := newRoutingMatrixMTASetup(t)
	s := &session{accounts: acc, remoteAddr: "203.0.113.9:2525", from: "sender@ext.test"}
	assertMatrixRejectAndExisting(t, s)
	if err := s.Rcpt("alerts@eu.local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("wildcard mailbox rcpt failed: %v", err)
	}
	if err := s.Rcpt("hook@eu.local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("wildcard webhook rcpt failed: %v", err)
	}
	raw := []byte("From: sender@ext.test\r\nSubject: Subdomain Routing\r\n\r\nHello matrix!\r\n")
	if err := s.Data(bytes.NewReader(raw)); err != nil {
		t.Fatalf("Data failed: %v", err)
	}
	assertTeamSubfolderAndWebhook(t, teamDir, aliceDir, acc)
}

func assertMatrixRejectAndExisting(t *testing.T, s *session) {
	t.Helper()
	if err := s.Rcpt("blocked@eu.local.test", smtp.RcptParams{}); err == nil {
		t.Fatal("expected 550 reject for blocked@eu.local.test")
	}
	if err := s.Rcpt("alice@local.test", smtp.RcptParams{}); err != nil {
		t.Fatalf("existing user rcpt failed: %v", err)
	}
}

func assertTeamSubfolderAndWebhook(t *testing.T, teamDir, aliceDir string, acc *fakeRoutingMatrixAccounts) {
	t.Helper()
	st := mustOpenCloseStore(t, teamDir)
	fid, ok, err := st.ResolveFolderPath("Sub/eu")
	if err != nil || !ok || fid == 0 {
		t.Fatalf("expected folder Sub/eu, got fid=%d ok=%t err=%v", fid, ok, err)
	}
	if total, unread, cErr := st.CountMessages(fid); cErr != nil || total != 1 || unread != 1 {
		t.Fatalf("expected 1 unread message in Sub/eu, got total=%d unread=%d err=%v", total, unread, cErr)
	}
	if len(acc.inbQueue) != 1 || acc.inbQueue[0].Recipient != "hook@eu.local.test" {
		t.Fatalf("expected 1 webhook enqueue, got %+v", acc.inbQueue)
	}
	mustOpenCloseStore(t, aliceDir)
	if len(acc.hits) < 3 {
		t.Fatalf("expected >=3 routing hits, got %d", len(acc.hits))
	}
}

func mustOpenCloseStore(t *testing.T, dir string) *objectstore.Store {
	t.Helper()
	st, err := objectstore.OpenExisting(dir)
	if err != nil {
		t.Fatalf("open store %s: %v", dir, err)
	}
	t.Cleanup(func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close store %s: %v", dir, cErr)
		}
	})
	return st
}

func TestRoutingMatrixSubmissionParity(t *testing.T) {
	acc, teamDir, aliceDir := newRoutingMatrixMTASetup(t)
	if aliceDir == "" {
		t.Fatal("missing alice mailbox dir")
	}
	raw := []byte("From: alice@local.test\r\nSubject: Internal Subdomain\r\n\r\nInternal send.\r\n")
	unres, err := DeliverAndRelay(acc, nil, "alice@local.test", []string{"ops@us.local.test", "blocked@us.local.test"}, raw, time.Now())
	if err != nil {
		t.Fatalf("DeliverAndRelay failed: %v", err)
	}
	if len(unres) != 1 || unres[0] != "blocked@us.local.test" {
		t.Fatalf("unresolved = %+v, want [blocked@us.local.test]", unres)
	}
	st, err := objectstore.OpenExisting(teamDir)
	if err != nil {
		t.Fatalf("open team store: %v", err)
	}
	defer func() {
		if cErr := st.Close(); cErr != nil {
			t.Errorf("close team store: %v", cErr)
		}
	}()
	if fid, ok, rErr := st.ResolveFolderPath("Sub/us"); rErr != nil || !ok || fid == 0 {
		t.Fatalf("expected submission folder Sub/us, got fid=%d ok=%t err=%v", fid, ok, rErr)
	}
}
