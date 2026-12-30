package dnssync

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"

	"hermex/internal/directory"
)

type fakeFullProvider struct {
	records   []libdns.Record
	setCalls  int
	lastSet   []libdns.Record
	failOnSet bool
}

func (f *fakeFullProvider) Verify(context.Context) error { return nil }

func (f *fakeFullProvider) GetRecords(context.Context, string) ([]libdns.Record, error) {
	return append([]libdns.Record(nil), f.records...), nil
}

func (f *fakeFullProvider) AppendRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	f.records = append(f.records, recs...)
	return recs, nil
}

func (f *fakeFullProvider) SetRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	f.setCalls++
	if f.failOnSet {
		return nil, context.DeadlineExceeded
	}
	f.lastSet = append([]libdns.Record(nil), recs...)
	if len(recs) == 0 {
		return nil, nil
	}
	replaceKey := recs[0].RR().Name + "|" + recs[0].RR().Type
	kept := make([]libdns.Record, 0, len(f.records))
	for _, r := range f.records {
		k := r.RR().Name + "|" + r.RR().Type
		if k != replaceKey {
			kept = append(kept, r)
		}
	}
	f.records = append(kept, recs...)
	return recs, nil
}

func (f *fakeFullProvider) DeleteRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	return recs, nil
}

func TestReconcilePreservesUnrelatedRootTXTAndHandlesSafety(t *testing.T) {
	prov := &fakeFullProvider{
		records: []libdns.Record{
			libdns.TXT{Name: "@", TTL: 300 * time.Second, Text: "google-site-verification=keep-me"},
			libdns.TXT{Name: "@", TTL: 300 * time.Second, Text: "v=spf1 include:old.example ~all"},
			libdns.Address{Name: "autodiscover", TTL: 300 * time.Second, IP: netip.MustParseAddr("192.0.2.50")},
		},
	}
	desired := []DesiredRecord{
		{Label: "MX", Name: "example.com", Type: "MX", Value: "10 mail.example.com"},
		{Label: "SPF", Name: "example.com", Type: "TXT", Value: "v=spf1 mx ~all"},
		{Label: "DKIM", Name: "hermex._domainkey.example.com", Type: "TXT", Value: "generate a DKIM key in the DKIM panel above"},
		{Label: "BIMI", Name: "default._bimi.example.com", Type: "TXT", Value: "v=BIMI1; l=https://example.com/bimi/logo.svg"},
		{Label: "DANE TLSA", Name: "_25._tcp.mail.otherzone.com", Type: "TLSA", Value: "3 1 1 deadbeef"},
		{Label: "Autodiscover", Name: "autodiscover.example.com", Type: "CNAME", Value: "mail.example.com"},
		{Label: "Egress PTR", Name: "10.2.0.192.in-addr.arpa", Type: "PTR", Value: "mail.example.com"},
	}
	groups := []string{directory.DNSSyncGroupMX, directory.DNSSyncGroupSPF, directory.DNSSyncGroupDKIM, directory.DNSSyncGroupDANE, directory.DNSSyncGroupAutodiscover, directory.DNSSyncGroupEgress}
	dryPlan, err := Reconcile(context.Background(), SyncRequest{Domain: "example.com", Zone: "example.com", Provider: prov, Groups: groups, DryRun: true, Desired: desired})
	if err != nil {
		t.Fatal(err)
	}
	assertDryRunSafety(t, prov, dryPlan)

	applyPlan, err := Reconcile(context.Background(), SyncRequest{Domain: "example.com", Zone: "example.com", Provider: prov, Groups: groups, DryRun: false, Desired: desired})
	if err != nil {
		t.Fatal(err)
	}
	if applyPlan.AppliedCount != 2 || applyPlan.ErrorCount != 1 {
		t.Fatalf("expected 2 applied and 1 conflict error, got %+v", applyPlan)
	}
	assertRootTXTPreserved(t, prov.records)
}

func assertDryRunSafety(t *testing.T, prov *fakeFullProvider, plan SyncPlan) {
	t.Helper()
	if prov.setCalls != 0 {
		t.Fatalf("dry run must not call SetRecords, got %d", prov.setCalls)
	}
	if plan.DriftCount != 2 || plan.OutOfZoneCount != 1 || plan.ErrorCount != 1 || plan.SkippedCount != 3 {
		t.Fatalf("unexpected dry run counts: %+v", plan)
	}
}

func assertRootTXTPreserved(t *testing.T, recs []libdns.Record) {
	t.Helper()
	hasGoogle, hasNewSPF, hasOldSPF := false, false, false
	for _, r := range recs {
		if r.RR().Name != "@" || r.RR().Type != "TXT" {
			continue
		}
		txt := r.RR().Data
		if txt == "google-site-verification=keep-me" {
			hasGoogle = true
		}
		if txt == "v=spf1 mx ~all" {
			hasNewSPF = true
		}
		if strings.Contains(txt, "old.example") {
			hasOldSPF = true
		}
	}
	if !hasGoogle || !hasNewSPF || hasOldSPF {
		t.Fatalf("root TXT merge invalid: google=%v newSPF=%v oldSPF=%v", hasGoogle, hasNewSPF, hasOldSPF)
	}
}

func TestReconcileInSyncSecondPass(t *testing.T) {
	prov := &fakeFullProvider{}
	req := SyncRequest{
		Domain:   "example.com",
		Zone:     "example.com",
		Provider: prov,
		Groups:   []string{directory.DNSSyncGroupMX, directory.DNSSyncGroupSPF},
		Desired: []DesiredRecord{
			{Label: "MX", Name: "example.com", Type: "MX", Value: "10 mail.example.com"},
			{Label: "SPF", Name: "example.com", Type: "TXT", Value: "v=spf1 mx ~all"},
		},
	}
	first, err := Reconcile(context.Background(), req)
	if err != nil || first.Status != directory.DNSSyncStatusRepaired || first.AppliedCount != 2 {
		t.Fatalf("first apply unexpected: %+v err=%v", first, err)
	}
	second, err := Reconcile(context.Background(), req)
	if err != nil || second.Status != directory.DNSSyncStatusInSync || second.InSyncCount != 2 || second.DriftCount != 0 {
		t.Fatalf("second pass unexpected: %+v err=%v", second, err)
	}
}

func TestReconcileHTTPSRecordCanonicalEqualityAndValidation(t *testing.T) {
	prov := &fakeFullProvider{}
	req := SyncRequest{
		Domain:   "example.com",
		Zone:     "example.com",
		Provider: prov,
		Groups:   []string{directory.DNSSyncGroupAutodiscover},
		Desired: []DesiredRecord{
			{Label: "HTTPS / ECH", Name: "mail.example.com", Type: "HTTPS", Value: `1 . alpn="h3,h2" ech="ZWNoLXRlc3QtY29uZmln"`},
		},
	}
	assertHTTPSFirstApply(t, req)
	prov.records = []libdns.Record{
		libdns.RR{Name: "mail", TTL: 300 * time.Second, Type: "HTTPS", Data: `1 . ech=ZWNoLXRlc3QtY29uZmln alpn=h3,h2`},
	}
	assertHTTPSCanonicalInSync(t, req)
	assertMalformedHTTPSRejected(t, req)
}

func assertHTTPSFirstApply(t *testing.T, req SyncRequest) {
	t.Helper()
	first, err := Reconcile(context.Background(), req)
	if err != nil || first.Status != directory.DNSSyncStatusRepaired || first.AppliedCount != 1 {
		t.Fatalf("first HTTPS apply unexpected: %+v err=%v", first, err)
	}
}

func assertHTTPSCanonicalInSync(t *testing.T, req SyncRequest) {
	t.Helper()
	second, err := Reconcile(context.Background(), req)
	if err != nil || second.Status != directory.DNSSyncStatusInSync || second.InSyncCount != 1 || second.DriftCount != 0 {
		t.Fatalf("second HTTPS pass should treat unquoted reordered params as in_sync: %+v err=%v", second, err)
	}
}

func assertMalformedHTTPSRejected(t *testing.T, req SyncRequest) {
	t.Helper()
	badReq := req
	badReq.Desired = []DesiredRecord{
		{Label: "HTTPS / ECH", Name: "mail.example.com", Type: "HTTPS", Value: `not-a-priority . alpn="h3"`},
	}
	badPlan, err := Reconcile(context.Background(), badReq)
	if err != nil || badPlan.ErrorCount != 1 || len(badPlan.Diffs) != 1 || badPlan.Diffs[0].Action != ActionError {
		t.Fatalf("malformed HTTPS value should fail with ActionError: %+v err=%v", badPlan, err)
	}
}
