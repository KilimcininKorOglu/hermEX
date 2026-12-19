package main

import (
	"bytes"
	"strings"
	"testing"

	"hermex/internal/directory"
)

func TestDMARCSPFCLIArgParsers(t *testing.T) {
	var pol directory.DomainDMARCPolicy
	for _, f := range []string{"--p=reject", "--sp=quarantine", "--pct=50", "--adkim=s", "--aspf=r", "--ruf-enabled=on", "--redact-pii=off", "--fo=1:d"} {
		if err := applyDMARCPolicyFlag(&pol, f); err != nil {
			t.Fatalf("applyDMARCPolicyFlag(%q): %v", f, err)
		}
	}
	if pol.P != "reject" || pol.SP != "quarantine" || pol.Pct != 50 || pol.ADKIM != "s" || !pol.RUFEnabled || pol.RedactRUFPII {
		t.Fatalf("unexpected parsed DMARC policy: %+v", pol)
	}
	if err := applyDMARCPolicyFlag(&pol, "--bogus=1"); err == nil {
		t.Fatal("expected unknown DMARC flag error")
	}
	assertDMARCSPFSecondaryParsers(t)
}

func assertDMARCSPFSecondaryParsers(t *testing.T) {
	t.Helper()
	opts, days, asJSON, err := parseSimulateDMARCArgs([]string{"--adkim=s", "--pct=25", "--days=7", "--json"}, "example.com")
	if err != nil || opts.ADKIM != "s" || opts.Pct != 25 || days != 7 || !asJSON {
		t.Fatalf("parseSimulateDMARCArgs mismatch: opts=%+v days=%d json=%t err=%v", opts, days, asJSON, err)
	}
	if _, _, _, badErr := parseSimulateDMARCArgs([]string{"--pct=120"}, "example.com"); badErr == nil {
		t.Fatal("expected pct > 100 rejection")
	}
	assertSPFFlattenerAndReportParsers(t)
}

func assertSPFFlattenerAndReportParsers(t *testing.T) {
	t.Helper()
	if _, _, badErr := parseValidateSPFArgs([]string{"--record=" + strings.Repeat("x", 5000)}); badErr == nil {
		t.Fatal("expected oversized SPF record rejection")
	}
	var fl directory.DomainSPFFlattener
	if err := applySPFFlattenerFlag(&fl, "--enabled=true"); err != nil || !fl.Enabled {
		t.Fatalf("applySPFFlattenerFlag enabled: %v", err)
	}
	mrOpts, mrErr := parseMailReportsOpts([]string{"--kind=failure", "--summary", "--source-ip=198.51.100.1", "--auth-failure=dmarc", "--dkim-domain=ex.com", "--search=foo"})
	if mrErr != nil || !mrOpts.summary || mrOpts.sourceIP != "198.51.100.1" {
		t.Fatalf("parseMailReportsOpts mismatch: %+v err=%v", mrOpts, mrErr)
	}
	if mrOpts.authFailure != "dmarc" || mrOpts.dkimDomain != "ex.com" || mrOpts.search != "foo" {
		t.Fatalf("parseMailReportsOpts filters mismatch: %+v", mrOpts)
	}
}

type fakeDMARCSPFMailSetupDir struct {
	*fakeSetupDir
	pol directory.DomainDMARCPolicy
	fl  directory.DomainSPFFlattener
}

func (f *fakeDMARCSPFMailSetupDir) GetDomainDMARCPolicy(int64, string) (directory.DomainDMARCPolicy, bool, error) {
	return f.pol, true, nil
}

func (f *fakeDMARCSPFMailSetupDir) GetDomainSPFFlattener(int64, string) (directory.DomainSPFFlattener, bool, error) {
	return f.fl, true, nil
}

func TestDMARCSPFWriteDNSRecordsParity(t *testing.T) {
	d := &fakeDMARCSPFMailSetupDir{
		fakeSetupDir: newFakeSetupDir("tenant.test"),
		pol: directory.DomainDMARCPolicy{
			Domain: "tenant.test", P: "reject", Pct: 100, ADKIM: "s", ASPF: "r",
			RUAURI: "mailto:postmaster@tenant.test", RUFEnabled: true, RUFURI: "mailto:ruf@tenant.test", FO: "1",
		},
		fl: directory.DomainSPFFlattener{
			Enabled: true,
			Chunks: []directory.SPFFlattenerChunk{
				{Name: "tenant.test", Value: "v=spf1 include:_spf1.tenant.test -all"},
				{Name: "_spf1.tenant.test", Value: "v=spf1 ip4:198.51.100.9 -all"},
			},
		},
	}
	var buf bytes.Buffer
	if err := writeDNSRecords(&buf, d, "tenant.test", "mail.tenant.test"); err != nil {
		t.Fatalf("writeDNSRecords: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"ruf=mailto:ruf@tenant.test", "include:_spf1.tenant.test", "_spf1.tenant.test\tv=spf1 ip4:198.51.100.9 -all"} {
		if !strings.Contains(out, want) {
			t.Fatalf("writeDNSRecords output missing %q:\n%s", want, out)
		}
	}
}
