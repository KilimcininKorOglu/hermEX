package directory

import (
	"testing"
	"time"
)

func TestDeliverabilityBounceClassificationRFC3463(t *testing.T) {
	cases := []struct {
		code   int
		detail string
		want   string
	}{
		{550, "5.1.1 User unknown", BounceCatInvalidRecipient},
		{552, "5.2.2 Quota exceeded", BounceCatMailboxFull},
		{550, "5.7.1 Relay access denied spam policy", BounceCatPolicyReputation},
		{554, "5.7.5 requiretls handshake certificate expired", BounceCatTLSSecurity},
		{552, "5.3.4 Message size exceeds limit", BounceCatContentSize},
		{421, "4.4.1 connection timed out", BounceCatNetworkTransient},
		{550, "5.0.0 permanent unknown failure", BounceCatOtherPermanent},
		{450, "4.0.0 temporary deferral", BounceCatOtherTransient},
	}
	for i := range cases {
		c := cases[i]
		if got := ClassifyBounce(c.code, c.detail); got != c.want {
			t.Fatalf("ClassifyBounce(%d, %q) = %q, want %q", c.code, c.detail, got, c.want)
		}
	}
}

func TestDeliverabilityObservatoryScopeAndAggregates(t *testing.T) {
	d, db := freshDirectory(t)
	if db == nil {
		t.Fatal("freshDirectory returned nil db")
	}
	domA := mustCreateDomain(t, d, t.TempDir(), "obs-a.test")
	domB := mustCreateDomain(t, d, t.TempDir(), "obs-b.test")
	day := time.Now().UTC().Format("2006-01-02")

	err := d.RecordTLSObservatoryBatch([]TLSObservatoryDelta{
		{Day: day, Direction: "outbound", Protocol: "relay", DomainID: domA, TLSVersion: "TLS 1.3", TLSCurve: "X25519MLKEM768", TLSPolicy: "sts", Outcome: "success", Sessions: 8},
		{Day: day, Direction: "outbound", Protocol: "relay", DomainID: domA, TLSVersion: "TLS 1.2", TLSCurve: "X25519", TLSPolicy: "tlsa", Outcome: "failure", Sessions: 2},
		{Day: day, Direction: "outbound", Protocol: "relay", DomainID: domB, TLSVersion: "TLS 1.3", TLSCurve: "X25519", TLSPolicy: "sts", Outcome: "success", Sessions: 5},
	})
	mustNoErr(t, "RecordTLSObservatoryBatch", err)
	seedObservatoryTracesAndWarmup(t, d, domA, domB)
	assertObservatoryScopes(t, d, domA, domB)
}

func seedObservatoryTracesAndWarmup(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	now := time.Now().UTC().Unix()
	_, err := d.RecordMessageTrace(MessageTrace{
		MessageID: "<b1@obs-a.test>", Direction: TraceDirectionOutbound, Sender: "a@obs-a.test",
		SenderDomainID: domA, Recipient: "bad@ext.test", Status: TraceStatusBounced,
		BounceCategory: BounceCatInvalidRecipient, TLSCurve: "X25519MLKEM768", StartedAt: now,
	})
	mustNoErr(t, "seed trace A", err)
	_, err = d.RecordMessageTrace(MessageTrace{
		MessageID: "<b2@obs-b.test>", Direction: TraceDirectionOutbound, Sender: "b@obs-b.test",
		SenderDomainID: domB, Recipient: "ok@ext.test", Status: TraceStatusRelayed,
		TLSCurve: "X25519", StartedAt: now,
	})
	mustNoErr(t, "seed trace B", err)
	poolID, err := d.CreateEgressIPPool(EgressIPPool{Name: "obs-pool", Enabled: true, IsDefault: true})
	mustNoErr(t, "create egress pool", err)
	_, err = d.AddEgressIP(EgressIP{PoolID: poolID, IP: "192.0.2.99", Weight: 100, Enabled: true, WarmupEnabled: true, WarmupProfile: WarmupProfileStandard, WarmupStartedAt: now, WarmupErrorThresholdPct: 15})
	mustNoErr(t, "add egress ip", err)
}

func assertObservatoryScopes(t *testing.T, d *SQLDirectory, domA, domB int64) {
	t.Helper()
	empty, err := d.GetDeliverabilityObservatory(DeliverabilityFilter{Days: 7})
	mustNoErr(t, "empty scope query", err)
	wantEq(t, "fail-closed sessions", empty.TLS.TotalSessions, int64(0))

	sysRep, err := d.GetDeliverabilityObservatory(DeliverabilityFilter{Days: 7, AllScopes: true, IncludeWarmup: true})
	mustNoErr(t, "system report", err)
	wantEq(t, "system total sessions", sysRep.TLS.TotalSessions, int64(15))
	wantEq(t, "system pqc sessions", sysRep.TLS.PQCSessions, int64(8))
	wantEq(t, "system hard bounces", sysRep.Bounces.HardBounces, int64(1))
	wantEq(t, "system warmup ip count", len(sysRep.WarmupIPs), 1)
	assertMergedPolicyCounts(t, sysRep.Policies)

	domRep, err := d.GetDeliverabilityObservatory(DeliverabilityFilter{Days: 7, DomainIDs: []int64{domA}, IncludeWarmup: false})
	mustNoErr(t, "domain report", err)
	wantEq(t, "domain A sessions", domRep.TLS.TotalSessions, int64(10))
	wantEq(t, "domain A excludes warmup", len(domRep.WarmupIPs), 0)
	if domB <= 0 {
		t.Fatal("expected domB > 0")
	}
	oldDay := time.Now().UTC().AddDate(0, 0, -120).Format("2006-01-02")
	mustNoErr(t, "seed old day", d.RecordTLSObservatoryBatch([]TLSObservatoryDelta{
		{Day: oldDay, Direction: "inbound", Protocol: "smtp", DomainID: domA, TLSVersion: "TLS 1.2", Outcome: "success", Sessions: 1},
	}))
	pruned, err := d.PruneTLSObservatoryDaily(time.Now().UTC().AddDate(0, 0, -90).Format("2006-01-02"))
	mustNoErr(t, "prune old day", err)
	wantEq(t, "pruned count", pruned, int64(1))
}

func assertMergedPolicyCounts(t *testing.T, policies []PolicySummaryStats) {
	t.Helper()
	wantEq(t, "merged policy count", len(policies), 2)
	wantEq(t, "first policy type", policies[0].PolicyType, "sts")
	wantEq(t, "sts success", policies[0].SuccessCount, int64(13))
	wantEq(t, "sts failure", policies[0].FailureCount, int64(0))
	wantEq(t, "second policy type", policies[1].PolicyType, "tlsa")
	wantEq(t, "tlsa success", policies[1].SuccessCount, int64(0))
	wantEq(t, "tlsa failure", policies[1].FailureCount, int64(2))
}
