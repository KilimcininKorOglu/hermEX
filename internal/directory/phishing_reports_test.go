package directory

import "testing"

func TestPhishingReportsCRUDAndFiltering(t *testing.T) {
	d := freshSQL(t)
	root := t.TempDir()
	dom := mustCreateDomain(t, d, root, "acme.test")
	other := mustCreateDomain(t, d, root, "other.test")

	if _, err := d.CreatePhishingReport(PhishingReport{ReportType: "invalid", Reporter: "alice@acme.test"}, nil); err == nil {
		t.Fatal("expected invalid report type to fail")
	}

	raw := []byte("From: phish@evil.example\r\nSubject: Reset Password\r\n\r\nClick here\r\n")
	id, err := d.CreatePhishingReport(PhishingReport{
		ReportType:   ReportTypePhishing,
		Reporter:     "Alice@acme.test",
		DomainID:     dom,
		FolderSlug:   "inbox",
		SourceUID:    42,
		MailFrom:     "phish@evil.example",
		Recipients:   []string{"alice@acme.test"},
		Subject:      "Reset Password",
		MessageIDHdr: "<phish-1@evil.example>",
		SHA256:       "deadbeef",
		SizeBytes:    int64(len(raw)),
		Comment:      "Fake login page",
		CreatedAt:    1200,
	}, raw)
	mustNoErr(t, "create phishing report", err)
	wantNonZeroID(t, "phishing report id", id)

	got, ok, err := d.GetPhishingReport(id)
	mustNoErr(t, "get phishing report", err)
	wantEq(t, "report found", ok, true)
	wantEq(t, "reporter lowercased", got.Reporter, "alice@acme.test")
	wantEq(t, "initial status", got.Status, PhishStatusOpen)
	wantEq(t, "arf sent false", got.ARFSent, false)

	gotRaw, okRaw, err := d.GetPhishingReportRaw(id)
	mustNoErr(t, "get raw report", err)
	wantEq(t, "raw found", okRaw, true)
	wantEq(t, "raw length", len(gotRaw), len(raw))

	mustNoErr(t, "mark arf sent", d.MarkPhishingReportARFSent(id, "secops@acme.test"))
	got, ok, err = d.GetPhishingReport(id)
	mustNoErr(t, "reload phishing report", err)
	wantEq(t, "reload ok", ok, true)
	wantEq(t, "arf sent true", got.ARFSent, true)
	wantEq(t, "arf target", got.ARFTarget, "secops@acme.test")

	allRows, err := d.ListPhishingReports(PhishingReportFilter{All: true, Status: PhishStatusOpen, Type: ReportTypePhishing})
	mustNoErr(t, "list open phishing reports", err)
	wantEq(t, "filtered open phishing count", len(allRows), 1)
	otherRows, err := d.ListPhishingReports(PhishingReportFilter{DomainIDs: []int64{other}})
	mustNoErr(t, "list other domain reports", err)
	wantEq(t, "other domain sees 0", len(otherRows), 0)

	decided, err := d.DecidePhishingReport(id, PhishStatusConfirmedPhishing, "secadmin@acme.test", "blocked domain", 1300)
	mustNoErr(t, "decide report", err)
	wantEq(t, "decide ok", decided, true)
	got, okDec, err := d.GetPhishingReport(id)
	mustNoErr(t, "reload decided", err)
	wantEq(t, "reload decided ok", okDec, true)
	wantEq(t, "decided status", got.Status, PhishStatusConfirmedPhishing)
	wantEq(t, "decided by", got.DecidedBy, "secadmin@acme.test")

	deleted, err := d.DeletePhishingReport(id)
	mustNoErr(t, "delete report", err)
	wantEq(t, "delete ok", deleted, true)
	rawAfter, okRawAfter, err := d.GetPhishingReportRaw(id)
	mustNoErr(t, "check raw cascaded", err)
	wantEq(t, "raw removed on delete", okRawAfter, false)
	wantEq(t, "raw empty on delete", len(rawAfter), 0)
}
