package main

import (
	"testing"

	"hermex/internal/directory"
)

func assertTransportCLIFlags(t *testing.T) {
	t.Helper()
	st := directory.DefaultTransportSecuritySettings()
	args := []string{
		"--http3=true", "--ech=true", "--ech-public-name=mail.example.test",
		"--csp-report=true", "--nel=false", "--nel-max-age=3600",
		"--nel-success-fraction=0.1", "--nel-failure-fraction=0.5", "--retention-days=14",
	}
	if err := applyTransportSecurityFlags(args, &st); err != nil {
		t.Fatalf("applyTransportSecurityFlags: %v", err)
	}
	if !st.HTTP3Enabled || !st.ECHEnabled || st.ECHPublicName != "mail.example.test" || st.NELEnabled {
		t.Fatalf("unexpected parsed booleans/name: %+v", st)
	}
	if st.NELMaxAge != 3600 || st.ReportRetentionDays != 14 {
		t.Fatalf("unexpected parsed numbers: %+v", st)
	}
	if err := applyTransportSecurityFlags([]string{"--bogus=1"}, &st); err == nil {
		t.Fatal("expected unknown option to fail")
	}
	if _, err := parseBrowserReportFlags([]string{"--limit=999"}); err == nil {
		t.Fatal("expected oversized limit to fail")
	}
}

func TestTransportSecurityCLICommandsAndFlags(t *testing.T) {
	names := make(map[string]bool)
	for i := range commands {
		names[commands[i].name] = true
	}
	want := []string{
		"show-transport-security",
		"set-transport-security",
		"list-ech-keys",
		"rotate-ech-key",
		"delete-ech-key",
		"list-browser-reports",
		"summarize-browser-reports",
		"prune-browser-reports",
	}
	for i := range want {
		if !names[want[i]] {
			t.Errorf("missing CLI subcommand %q", want[i])
		}
	}
	assertTransportCLIFlags(t)
}
