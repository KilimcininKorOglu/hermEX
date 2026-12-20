package main

import (
	"testing"
)

func TestClusterDrainCLIRegistrationAndFlags(t *testing.T) {
	assertClusterDrainRegistered(t)
	assertClusterDrainRejectsBadFlags(t)
	assertClusterDrainValidFlags(t)
	assertClusterDrainLabels(t)
}

func assertClusterDrainRegistered(t *testing.T) {
	t.Helper()
	for i := range commands {
		if commands[i].name == "cluster-drain" {
			return
		}
	}
	t.Fatal("missing cluster-drain CLI subcommand")
}

func assertClusterDrainRejectsBadFlags(t *testing.T) {
	t.Helper()
	if _, err := parseClusterDrainStartFlags([]string{"--node=999"}, 0); err == nil {
		t.Fatal("expected invalid node id error")
	}
	if _, err := parseClusterDrainStartFlags([]string{"--timeout=1"}, 0); err == nil {
		t.Fatal("expected invalid timeout error")
	}
}

func assertClusterDrainValidFlags(t *testing.T) {
	t.Helper()
	opts, err := parseClusterDrainStartFlags([]string{
		"--node=1", "--reason=kernel", "--timeout=120", "--evacuate", "--ignore-deferred", "--force",
	}, 0)
	if err != nil {
		t.Fatalf("parseClusterDrainStartFlags: %v", err)
	}
	if opts.NodeID != 1 || opts.Reason != "kernel" || opts.TimeoutSeconds != 120 || !opts.EvacuateMailboxes || !opts.IgnoreDeferredMail || !opts.Force {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
}

func assertClusterDrainLabels(t *testing.T) {
	t.Helper()
	if got := formatDrainStatusLabel("Up", "maintenance"); got != "Up (maintenance)" {
		t.Fatalf("formatDrainStatusLabel = %q, want Up (maintenance)", got)
	}
	if got := formatDrainStatusLabel("Up", "active"); got != "Up" {
		t.Fatalf("formatDrainStatusLabel active = %q, want Up", got)
	}
	if got := drainNodeArgLabel(2); got != "2" {
		t.Fatalf("drainNodeArgLabel(2) = %q, want 2", got)
	}
}
