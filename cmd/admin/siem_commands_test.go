package main

import (
	"strings"
	"testing"

	"hermex/internal/directory"
)

func mustApplySIEMFlags(t *testing.T, opts *siemCLIOpts, flags []string) {
	t.Helper()
	for _, f := range flags {
		if err := applySIEMFlag(f, opts); err != nil {
			t.Fatalf("applySIEMFlag(%q): %v", f, err)
		}
	}
}

func TestApplySIEMFlag(t *testing.T) {
	opts := siemCLIOpts{sink: directory.SIEMSink{Enabled: true}}
	mustApplySIEMFlags(t, &opts, []string{
		"--name=QRadar",
		"--kind=syslog_tls",
		"--format=leef",
		"--endpoint=siem.example.com:6514",
		"--framing=octet_counting",
		"--facility=13",
		"--app-name=hermEX",
		"--sources=admin_api,mcp",
		"--categories=auth,role",
		"--outcomes=denied,failure",
		"--batch-size=250",
		"--start-from=beginning",
		"--allow-internal=false",
	})
	if opts.sink.Name != "QRadar" || opts.sink.Kind != "syslog_tls" || opts.sink.Format != "leef" {
		t.Fatalf("unexpected basic SIEM opts: %+v", opts.sink)
	}
	if opts.sink.BatchSize != 250 || len(opts.sink.Sources) != 2 || opts.startFrom != "beginning" {
		t.Fatalf("unexpected filter/batch SIEM opts: %+v", opts)
	}
	if err := applySIEMFlag("--bogus=1", &opts); err == nil {
		t.Fatal("expected error for unknown SIEM flag")
	}
}

func TestBuildAuditExportCEFAndLEEF(t *testing.T) {
	ev := []directory.AuditEvent{{ID: 1, Source: directory.AuditSourceMCP, Category: "role", Action: "role.grant", Outcome: directory.AuditOutcomeSuccess}}
	cef, err := buildAuditExportPayload("cef", ev, 1)
	if err != nil || !strings.Contains(string(cef), "CEF:0|hermEX|hermEX|1.0|role.grant|") {
		t.Fatalf("buildAuditExportPayload cef = (%q, %v)", string(cef), err)
	}
	leef, err := buildAuditExportPayload("leef", ev, 1)
	if err != nil || !strings.Contains(string(leef), "LEEF:2.0|hermEX|hermEX|1.0|role.grant|") {
		t.Fatalf("buildAuditExportPayload leef = (%q, %v)", string(leef), err)
	}
}
