package main

import (
	"testing"

	"hermex/internal/directory"
	"hermex/internal/storageanalytics"
)

func TestParseStorageOverviewCLIFlags(t *testing.T) {
	opts, err := parseStorageOverviewCLIFlags([]string{
		"--org-id=4", "--domain-id=1", "--days=14", "--inactive-days=60",
		"--account-kind=SHARED", "--top=5", "--live=true",
	})
	if err != nil {
		t.Fatalf("valid flags failed: %v", err)
	}
	assertParsedOverviewOpts(t, opts)
	for _, bad := range [][]string{
		{"--org-id=-1"},
		{"--days=0"},
		{"--unknown=1"},
		{"badflag"},
	} {
		if _, bErr := parseStorageOverviewCLIFlags(bad); bErr == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
}

func assertParsedOverviewOpts(t *testing.T, opts storageanalytics.OverviewOptions) {
	t.Helper()
	if opts.OrgID != 4 || opts.DomainID != 1 || opts.Days != 14 {
		t.Fatalf("unexpected scope opts: %+v", opts)
	}
	if opts.InactiveDays != 60 || opts.AccountKind != "shared" || opts.TopLimit != 5 || !opts.Live {
		t.Fatalf("unexpected window opts: %+v", opts)
	}
}

func TestParseChargebackRateCLIFlags(t *testing.T) {
	plan := directory.ChargebackRatePlan{OrgID: 0, Currency: "USD"}
	if err := parseChargebackRateCLIFlags([]string{
		"--currency=eur", "--mailbox-cents=450", "--shared-cents=150",
		"--included-gib=12.5", "--gib-cents=80", "--outbound-1k-cents=30",
	}, &plan); err != nil {
		t.Fatalf("valid rate flags failed: %v", err)
	}
	if plan.Currency != "EUR" || plan.PricePerMailboxCents != 450 || plan.IncludedGiBPerMailbox != 12.5 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	badPlan := directory.ChargebackRatePlan{OrgID: 0, Currency: "USD"}
	if err := parseChargebackRateCLIFlags([]string{"--currency=ZZ"}, &badPlan); err == nil {
		t.Fatal("expected invalid currency rejection")
	}
	negPlan := directory.ChargebackRatePlan{OrgID: 0, Currency: "USD"}
	if err := parseChargebackRateCLIFlags([]string{"--mailbox-cents=-5"}, &negPlan); err == nil {
		t.Fatal("expected negative price rejection")
	}
}

func TestApplyStorageSettingsFlag(t *testing.T) {
	set := directory.DefaultStorageAnalyticsSettings()
	for _, arg := range []string{"--enabled=false", "--hour-utc=5", "--inactive-days=45", "--retention-days=180"} {
		if err := applyStorageSettingsFlag(arg, &set); err != nil {
			t.Fatalf("valid setting flag %q failed: %v", arg, err)
		}
	}
	if set.Enabled || set.SnapshotHourUTC != 5 || set.InactiveDaysDefault != 45 || set.RetentionDays != 180 {
		t.Fatalf("unexpected settings: %+v", set)
	}
	if err := applyStorageSettingsFlag("--bad=1", &set); err == nil {
		t.Fatal("expected unknown option rejection")
	}
}
