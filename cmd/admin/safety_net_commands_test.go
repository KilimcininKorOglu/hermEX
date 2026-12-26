package main

import (
	"testing"
)

func TestParseSafetyNetCLIFlags(t *testing.T) {
	f, err := parseSafetyNetCLIFilter([]string{
		"--kind=local", "--recipient=alice@one.test", "--domain=one.test", "--node=2", "--since=100", "--until=200", "--limit=10",
	})
	if err != nil {
		t.Fatalf("parseSafetyNetCLIFilter: %v", err)
	}
	if f.Kind != "local" || f.Recipient != "alice@one.test" || f.NodeID == nil || *f.NodeID != 2 || f.Limit != 10 {
		t.Fatalf("filter = %+v", f)
	}
	badF, berr := parseSafetyNetCLIFilter([]string{"--kind=invalid"})
	if berr == nil || badF.Kind != "" {
		t.Fatalf("invalid kind = (%+v, %v), want error", badF, berr)
	}
}

func TestParseSafetyNetReplayCLIOpts(t *testing.T) {
	opts, rerr := parseReplayCLIOpts([]string{"--id=7", "--mode=relay", "--skip-existing=false", "--dry-run"})
	if rerr != nil {
		t.Fatalf("parseReplayCLIOpts: %v", rerr)
	}
	if opts.id != 7 || opts.mode != "relay" || opts.skipExisting || !opts.dryRun {
		t.Fatalf("opts = %+v", opts)
	}
	badOpts, merr := parseReplayCLIOpts([]string{"--mode=bad"})
	if merr == nil || badOpts.id != 0 {
		t.Fatalf("invalid mode = (%+v, %v), want error", badOpts, merr)
	}
}
