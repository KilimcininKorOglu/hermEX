package directory

import (
	"testing"
	"time"

	"hermex/internal/mailreport"
)

func setupDMARCSPFTestDir(t *testing.T) *SQLDirectory {
	t.Helper()
	dir := setupWebhookTestDir(t)
	cleanDMARCSPFTables(t, dir)
	t.Cleanup(func() { cleanDMARCSPFTables(t, dir) })
	return dir
}

func cleanDMARCSPFTables(t *testing.T, dir *SQLDirectory) {
	t.Helper()
	for _, stmt := range []string{
		`DELETE FROM domain_dmarc_policies`,
		`DELETE FROM domain_spf_flattener`,
		`DELETE FROM dmarc_failure_reports`,
		`DELETE FROM dmarc_report_records`,
		`DELETE FROM dmarc_reports`,
	} {
		if _, err := dir.db.Exec(stmt); err != nil {
			t.Fatalf("clean dmarc_spf table (%s): %v", stmt, err)
		}
	}
}

func TestDMARCSPFPoliciesAndFlattenerCRUD(t *testing.T) {
	dir := setupDMARCSPFTestDir(t)
	domID, err := dir.CreateDomain("dmarcspf.local", "/tmp/dmarcspf.local")
	if err != nil {
		t.Fatal(err)
	}
	assertDMARCPolicyCRUD(t, dir, domID)
	assertSPFFlattenerCRUD(t, dir, domID)
}

func assertDMARCPolicyCRUD(t *testing.T, dir *SQLDirectory, domID int64) {
	t.Helper()
	def, found, err := dir.GetDomainDMARCPolicy(domID, "dmarcspf.local")
	if err != nil || found {
		t.Fatalf("unexpected default policy state: %+v found=%v err=%v", def, found, err)
	}
	if def.P != "quarantine" || !def.RedactRUFPII {
		t.Fatalf("unexpected default policy values: %+v", def)
	}
	bad := def
	bad.RUFURI = "http://evil.invalid"
	if _, bErr := dir.SetDomainDMARCPolicy(bad, "sys"); bErr == nil {
		t.Fatalf("expected non-mailto URI refusal")
	}
	assertDMARCPolicyRoundTrip(t, dir, domID)
}

func assertDMARCPolicyRoundTrip(t *testing.T, dir *SQLDirectory, domID int64) {
	t.Helper()
	want := DomainDMARCPolicy{
		DomainID: domID, P: "reject", SP: "quarantine", Pct: 50,
		ADKIM: "s", ASPF: "r", RUAURI: "mailto:postmaster@dmarcspf.local",
		RUFEnabled: true, RUFURI: "mailto:ruf@dmarcspf.local", FO: "0:1", RedactRUFPII: true,
	}
	saved, sErr := dir.SetDomainDMARCPolicy(want, "sys@dmarcspf.local")
	if sErr != nil || saved.P != "reject" || !saved.RUFEnabled {
		t.Fatalf("SetDomainDMARCPolicy failed: %+v err=%v", saved, sErr)
	}
	got, gFound, gErr := dir.GetDomainDMARCPolicy(domID, "dmarcspf.local")
	if gErr != nil || !gFound || got.FO != "0:1" || got.Pct != 50 {
		t.Fatalf("GetDomainDMARCPolicy mismatch: %+v found=%v err=%v", got, gFound, gErr)
	}
}

func assertSPFFlattenerCRUD(t *testing.T, dir *SQLDirectory, domID int64) {
	t.Helper()
	_, sErr := dir.SetDomainSPFFlattener(DomainSPFFlattener{
		DomainID: domID, Enabled: true, SourceRecord: "v=spf1 include:_a.example ~all",
		FlattenedRecord: "v=spf1 ip4:192.0.2.1 ~all",
		Chunks:          []SPFFlattenerChunk{{Name: "dmarcspf.local", Value: "v=spf1 ip4:192.0.2.1 ~all"}},
		LookupCount:     12, VoidLookupCount: 1, IPHash: "abc", RefreshIntervalS: 600, LastCheckedAt: 10,
	}, "sys")
	if sErr != nil {
		t.Fatalf("SetDomainSPFFlattener: %v", sErr)
	}
	due, dErr := dir.ListDueSPFFlatteners(time.Now().UTC().Unix(), 10)
	if dErr != nil || len(due) != 1 || due[0].DomainID != domID {
		t.Fatalf("expected due flattener: %+v err=%v", due, dErr)
	}
}

func TestDMARCSPFFailureFilterSummaryAndSimulatorRecords(t *testing.T) {
	dir := setupDMARCSPFTestDir(t)
	domID, err := dir.CreateDomain("ruffilt.local", "/tmp/ruffilt.local")
	if err != nil {
		t.Fatal(err)
	}
	id, sErr := dir.StoreDMARCFailure(ReportSource{DomainID: domID, ReceivedAt: time.Now().UTC().Unix(), Via: ViaMail}, &mailreport.Failure{
		SourceIP: "198.51.100.5", AuthFailure: "dmarc", OriginalMailFrom: "ceo@ruffilt.local",
		DKIMDomain: "mail.ruffilt.local", IdentityAlignment: "none", UserAgent: "reporter/1.0",
		OriginalHeaders: "Subject: Secret\r\nFrom: ceo@ruffilt.local\r\n",
	})
	if sErr != nil || id <= 0 {
		t.Fatalf("StoreDMARCFailure: id=%d err=%v", id, sErr)
	}
	assertFailureFilterAndDelete(t, dir, id)
}

func assertFailureFilterAndDelete(t *testing.T, dir *SQLDirectory, id int64) {
	t.Helper()
	filt := DMARCFailureFilter{ReportFilter: ReportFilter{All: true, Limit: 20}, SourceIP: "198.51.100.5", Search: "Secret"}
	rows, lErr := dir.ListDMARCFailuresFiltered(filt)
	if lErr != nil || len(rows) != 1 {
		t.Fatalf("filtered failure count mismatch: %+v err=%v", rows, lErr)
	}
	if rows[0].IdentityAlignment != "none" || rows[0].UserAgent != "reporter/1.0" {
		t.Fatalf("failure metadata mismatch: %+v", rows[0])
	}
	sum, sumErr := dir.DMARCFailureSummary(filt)
	if sumErr != nil || len(sum) != 1 || sum[0].Count != 1 {
		t.Fatalf("failure summary mismatch: %+v err=%v", sum, sumErr)
	}
	if ok, dErr := dir.DeleteDMARCFailure(id); dErr != nil || !ok {
		t.Fatalf("DeleteDMARCFailure: ok=%v err=%v", ok, dErr)
	}
}
