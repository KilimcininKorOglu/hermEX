package main

import (
	"slices"
	"testing"
)

func TestDeliverabilityObservatoryCLIAndFlags(t *testing.T) {
	names := make([]string, 0, len(commands))
	for i := range commands {
		names = append(names, commands[i].name)
	}
	if !slices.Contains(names, "deliverability-observatory") {
		t.Fatal("missing deliverability-observatory command")
	}
	opts, err := parseDelivObsFlags([]string{"--days=30", "--domain-id=2", "--direction=outbound", "--protocol=relay"})
	if err != nil {
		t.Fatalf("parseDelivObsFlags: %v", err)
	}
	if opts.days != 30 || opts.domainID != 2 || opts.direction != "outbound" || opts.protocol != "relay" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	for _, bad := range [][]string{{"--days=15"}, {"--domain-id=0"}, {"--direction=sideways"}, {"--bogus=1"}} {
		if _, err := parseDelivObsFlags(bad); err == nil {
			t.Fatalf("expected error for %v", bad)
		}
	}
}
