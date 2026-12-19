package dmarctools

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"hermex/internal/directory"
)

type fakeDNS struct {
	txts  map[string][]string
	mxs   map[string][]*net.MX
	hosts map[string][]string
}

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if vals, ok := f.txts[strings.ToLower(name)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if vals, ok := f.mxs[strings.ToLower(name)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	if vals, ok := f.hosts[strings.ToLower(host)]; ok {
		return vals, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestAnalyzeSPFExceedsTenLookupsAndFlattens(t *testing.T) {
	txts := map[string][]string{}
	var includes []string
	for i := 1; i <= 11; i++ {
		name := fmt.Sprintf("inc%d.example.org", i)
		includes = append(includes, "include:"+name)
		txts[name] = []string{fmt.Sprintf("v=spf1 ip4:198.51.100.%d ~all", i)}
	}
	txts["example.com"] = []string{"v=spf1 " + strings.Join(includes, " ") + " -all"}
	res := AnalyzeSPF(context.Background(), fakeDNS{txts: txts}, "example.com", "")
	if res.Valid || !res.PermError || res.LookupCount != 11 {
		t.Fatalf("expected PermError with 11 lookups, got valid=%v perm=%v lookups=%d", res.Valid, res.PermError, res.LookupCount)
	}
	if len(res.Prefixes) != 11 || !strings.Contains(res.Flattened, "ip4:198.51.100.1") {
		t.Fatalf("unexpected flattened SPF: prefixes=%d flattened=%q", len(res.Prefixes), res.Flattened)
	}
	if res.IPHash == "" {
		t.Fatalf("expected non-empty IPHash")
	}
}

func TestAnalyzeSPFDetectsLoop(t *testing.T) {
	dns := fakeDNS{txts: map[string][]string{
		"a.example": {"v=spf1 include:b.example ~all"},
		"b.example": {"v=spf1 include:a.example ~all"},
	}}
	res := AnalyzeSPF(context.Background(), dns, "a.example", "")
	if !res.LoopDetected || !res.PermError || res.Valid {
		t.Fatalf("expected loop PermError, got %+v", res)
	}
}

func TestSimulatePolicyStrictVsRelaxedAndPct(t *testing.T) {
	records := []directory.DMARCSimulatorRecord{
		{
			SourceIP: "192.0.2.10", Count: 100, HeaderFrom: "example.com",
			EnvelopeFrom: "bounce.example.com", DKIMResults: "mail.example.com/s1=pass", SPFResults: "bounce.example.com=pass",
		},
		{
			SourceIP: "203.0.113.5", Count: 20, HeaderFrom: "sub.example.com",
			EnvelopeFrom: "other.invalid", DKIMResults: "other.invalid/s1=fail", SPFResults: "other.invalid=pass",
		},
	}
	relaxed := SimulatePolicy(SimOptions{Domain: "example.com", ADKIM: "r", ASPF: "r", Pct: 50, SP: "quarantine"}, records)
	if relaxed.Impacts[0].Pass != 100 || relaxed.Impacts[0].Fail != 20 {
		t.Fatalf("unexpected relaxed pass/fail: %+v", relaxed.Impacts[0])
	}
	if relaxed.Impacts[2].Quarantine != 10 || relaxed.Impacts[2].None != 10 {
		t.Fatalf("expected sp=quarantine and pct=50 split on reject row, got %+v", relaxed.Impacts[2])
	}
	strict := SimulatePolicy(SimOptions{Domain: "example.com", ADKIM: "s", ASPF: "s", Pct: 100}, records)
	if strict.Impacts[0].Pass != 0 || strict.Impacts[0].Fail != 120 {
		t.Fatalf("expected strict alignment failure on subdomain senders, got %+v", strict.Impacts[0])
	}
}

func TestRedactHeadersMasksPIIAndBuildDMARCRecord(t *testing.T) {
	raw := "From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Confidential\r\n folded line\r\nAuthorization: Bearer secret\r\nX-Test: ok\r\n"
	masked := RedactHeaders(raw)
	if strings.Contains(masked, "Confidential") || strings.Contains(masked, "folded line") || strings.Contains(masked, "secret") || strings.Contains(masked, "bob@example.com") {
		t.Fatalf("PII leaked in redacted headers: %q", masked)
	}
	if !strings.Contains(masked, "Subject: [REDACTED]") || !strings.Contains(masked, "From: alice@example.com") || !strings.Contains(masked, "X-Test: ok") {
		t.Fatalf("unexpected redacted headers: %q", masked)
	}
	rec := BuildDMARCRecord(directory.DomainDMARCPolicy{
		Domain: "example.com", P: "reject", SP: "quarantine", Pct: 50,
		ADKIM: "s", ASPF: "r", RUAURI: "mailto:postmaster@example.com",
		RUFEnabled: true, RUFURI: "mailto:ruf@example.com", FO: "0:1",
	})
	for _, want := range []string{"v=DMARC1", "p=reject", "sp=quarantine", "pct=50", "adkim=s", "ruf=mailto:ruf@example.com", "fo=0:1"} {
		if !strings.Contains(rec, want) {
			t.Fatalf("missing %q in built DMARC record %q", want, rec)
		}
	}
}
