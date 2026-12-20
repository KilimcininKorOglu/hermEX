package mailtips

import (
	"context"
	"errors"
	"testing"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
)

type fakeMailTipDir struct {
	targets    map[string]directory.MailTipTarget
	scopes     map[string]string
	domScopes  map[string]string
	members    map[string][]string
	expandRes  map[string]directory.MListResult
	trRules    []directory.TransportRule
	maxBytes   int64
	hasMaxRow  bool
	identities map[string][]string
	routing    map[string][]directory.RecipientRoutingRule
}

func (f *fakeMailTipDir) Resolve(address string) (string, bool) {
	t, ok := f.targets[address]
	if !ok || t.Maildir == "" {
		return "", false
	}
	return t.Maildir, true
}

func (f *fakeMailTipDir) SameScope(caller, other string) (bool, error) {
	ca, okA := f.scopes[caller]
	cb, okB := f.scopes[other]
	return okA && okB && ca == cb, nil
}

func (f *fakeMailTipDir) LookupMailTipTarget(address string) (directory.MailTipTarget, error) {
	if t, ok := f.targets[address]; ok {
		return t, nil
	}
	return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, nil
}

func (f *fakeMailTipDir) DomainInCallerScope(caller, domain string) (bool, error) {
	return f.scopes[caller] != "" && f.domScopes[domain] == f.scopes[caller], nil
}

func (f *fakeMailTipDir) ResolveAddressScope(caller, address string) (bool, error) {
	if same, err := f.SameScope(caller, address); err == nil && same {
		return true, nil
	}
	return f.DomainInCallerScope(caller, directory.AddressDomain(address))
}

func (f *fakeMailTipDir) GetMessageSizeSettings() (directory.MessageSizeSettings, bool, error) {
	return directory.MessageSizeSettings{MaxInboundBytes: f.maxBytes}, f.hasMaxRow, nil
}

func (f *fakeMailTipDir) ExpandMList(listAddr, _ string) ([]string, directory.MListResult, error) {
	if res, ok := f.expandRes[listAddr]; ok {
		return f.members[listAddr], res, nil
	}
	if m, ok := f.members[listAddr]; ok {
		return m, directory.MListOK, nil
	}
	return nil, directory.MListNone, nil
}

func (f *fakeMailTipDir) BrowseMListMembers(listAddr string) ([]string, bool, error) {
	m, ok := f.members[listAddr]
	return m, ok, nil
}

func (f *fakeMailTipDir) ListActiveTransportRules() ([]directory.TransportRule, error) {
	return f.trRules, nil
}

func (f *fakeMailTipDir) DomainScope(domain string) (int64, int64, bool, error) {
	if org := f.domScopes[domain]; org == "orgA" {
		return 1, 10, true, nil
	}
	if org := f.domScopes[domain]; org == "orgB" {
		return 2, 20, true, nil
	}
	return 0, 0, false, nil
}

func (f *fakeMailTipDir) ListActiveRecipientRoutingRulesForDomain(domainName string) ([]directory.RecipientRoutingRule, error) {
	return f.routing[domainName], nil
}

func (f *fakeMailTipDir) Identities(user string) ([]string, error) {
	return f.identities[user], nil
}

type fakeBridge struct {
	remote map[string]int
	resp   podbridge.MailTipsResp
	err    error
}

func (b fakeBridge) ResolveUserRemote(email string) (int, bool) {
	n, ok := b.remote[email]
	return n, ok
}

func (b fakeBridge) GetMailTipsDetail(context.Context, int, string, int64) (podbridge.MailTipsResp, error) {
	return b.resp, b.err
}

func TestParseRequestedAndFilter(t *testing.T) {
	mask, err := ParseRequested("CustomMailTip ModerationStatus")
	if err != nil {
		t.Fatalf("ParseRequested valid: %v", err)
	}
	if !mask.Has(TipCustomMailTip) || !mask.Has(TipModerationStatus) || mask.Has(TipOutOfOffice) {
		t.Fatalf("unexpected mask: %v", FormatRequested(mask))
	}
	if _, badErr := ParseRequested("BogusTip"); badErr == nil {
		t.Fatalf("expected error for unknown MailTipsRequested token")
	}
}

func TestEvaluatorAllTipsAndTenantIsolation(t *testing.T) {
	bobDir := t.TempDir()
	st, err := objectstore.Open(bobDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetOOFSettings(objectstore.OOFSettings{Enabled: true, InternalReply: "On leave", Start: 100, End: 500}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	dir := buildEvalTestDir(bobDir)
	ev := Evaluator{Accounts: dir}
	res := ev.Evaluate(context.Background(), "alice@acme.test", "alice@acme.test", []Recipient{
		{EmailAddress: "bob@acme.test"},
		{EmailAddress: "eng@acme.test"},
		{EmailAddress: "missing@acme.test"},
		{EmailAddress: "ceo@other.test"},
	}, TipAll, 200)
	if len(res) != 4 {
		t.Fatalf("got %d results, want 4", len(res))
	}
	assertEvalResults(t, res)
}

func buildEvalTestDir(bobDir string) *fakeMailTipDir {
	return &fakeMailTipDir{
		domScopes: map[string]string{"acme.test": "orgA", "other.test": "orgB"},
		scopes: map[string]string{
			"alice@acme.test": "orgA",
			"bob@acme.test":   "orgA",
			"eng@acme.test":   "orgA",
			"ceo@other.test":  "orgB",
		},
		targets: map[string]directory.MailTipTarget{
			"bob@acme.test":  {Kind: directory.MailTipKindMailbox, Canonical: "bob@acme.test", Maildir: bobDir, CustomMailTip: "Ping Slack first"},
			"eng@acme.test":  {Kind: directory.MailTipKindMList, Canonical: "eng@acme.test", ModerationEnabled: true, Moderators: []string{"lead@acme.test"}},
			"ceo@other.test": {Kind: directory.MailTipKindMailbox, Canonical: "ceo@other.test", CustomMailTip: "SECRET TENANT TIP"},
		},
		members:   map[string][]string{"eng@acme.test": {"alice@acme.test", "bob@acme.test", "vendor@ext.example", "eng@acme.test"}},
		expandRes: map[string]directory.MListResult{"eng@acme.test": directory.MListPrivilSpecified},
		maxBytes:  10 << 20,
		hasMaxRow: true,
	}
}

func assertEvalResults(t *testing.T, res []Result) {
	t.Helper()
	assertBobTipResult(t, res[0])
	assertEngListTipResult(t, res[1])
	assertInvalidAndForeignResults(t, res[2], res[3])
}

func assertBobTipResult(t *testing.T, r Result) {
	t.Helper()
	if r.OutOfOffice == nil || r.OutOfOffice.Message != "On leave" || r.CustomMailTip != "Ping Slack first" {
		t.Fatalf("bob tips = %+v", r)
	}
}

func assertEngListTipResult(t *testing.T, r Result) {
	t.Helper()
	if r.TotalMemberCount == nil || *r.TotalMemberCount != 3 || r.ExternalMemberCount == nil || *r.ExternalMemberCount != 1 {
		t.Fatalf("eng counts = %+v", r)
	}
	if r.IsModerated == nil || !*r.IsModerated || r.DeliveryRestricted == nil || !*r.DeliveryRestricted {
		t.Fatalf("eng mod/restrict = %+v", r)
	}
}

func assertInvalidAndForeignResults(t *testing.T, missing, foreign Result) {
	t.Helper()
	if missing.InvalidRecipient == nil || !*missing.InvalidRecipient {
		t.Fatalf("missing@acme.test expected InvalidRecipient=true, got %+v", missing)
	}
	if foreign.InvalidRecipient == nil || *foreign.InvalidRecipient || foreign.Scope == nil || *foreign.Scope != ScopeExternal || foreign.CustomMailTip != "" {
		t.Fatalf("cross-tenant leak check failed: %+v", foreign)
	}
}

func TestEvaluatorRemotePendingAndFilter(t *testing.T) {
	dir := &fakeMailTipDir{
		domScopes: map[string]string{"acme.test": "orgA"},
		scopes:    map[string]string{"alice@acme.test": "orgA", "bob@acme.test": "orgA"},
		targets: map[string]directory.MailTipTarget{
			"bob@acme.test": {Kind: directory.MailTipKindMailbox, Canonical: "bob@acme.test", CustomMailTip: "Only tip"},
		},
	}
	ev := Evaluator{Accounts: dir, Bridge: fakeBridge{remote: map[string]int{"bob@acme.test": 2}, err: errors.New("pod down")}}
	res := ev.Evaluate(context.Background(), "alice@acme.test", "alice@acme.test", []Recipient{{EmailAddress: "bob@acme.test"}}, TipOutOfOffice|TipMailboxFull|TipCustomMailTip, 100)
	if !res[0].Pending.Has(TipOutOfOffice) || !res[0].Pending.Has(TipMailboxFull) {
		t.Fatalf("expected Pending OOF/MailboxFull on bridge failure, got %v", res[0].PendingTokens)
	}
	if res[0].CustomMailTip != "Only tip" {
		t.Fatalf("CustomMailTip = %q", res[0].CustomMailTip)
	}
	filtered := ev.Evaluate(context.Background(), "alice@acme.test", "alice@acme.test", []Recipient{{EmailAddress: "bob@acme.test"}}, TipCustomMailTip, 100)
	if filtered[0].InvalidRecipient != nil || filtered[0].Scope != nil || filtered[0].CustomMailTip != "Only tip" {
		t.Fatalf("filter leaked unrequested fields: %+v", filtered[0])
	}
}
