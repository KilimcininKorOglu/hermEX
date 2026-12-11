package main

import (
	"context"
	"testing"

	"hermex/internal/directory"
)

func TestClusterHAAndDAGCLIFlagParsers(t *testing.T) {
	cfg := directory.DefaultClusterHASettings()
	if err := applyClusterHASetFlags(&cfg, []string{"--probe-interval=25", "--auto-failover=true", "--rebalance-threshold=15"}); err != nil {
		t.Fatalf("valid cluster-ha flags failed: %v", err)
	}
	if cfg.ProbeIntervalSeconds != 25 || !cfg.AutoFailoverEnabled || cfg.RebalanceThresholdPct != 15 {
		t.Fatalf("unexpected parsed settings: %+v", cfg)
	}
	if err := applyClusterHASetFlags(&cfg, []string{"--probe-interval=9999"}); err == nil {
		t.Fatal("expected error for out-of-range --probe-interval")
	}
	assertCSVNodeIDParser(t)
}

func assertCSVNodeIDParser(t *testing.T) {
	t.Helper()
	nodes, err := parseOptionalCSVInts("0, 1, 2")
	if err != nil || len(nodes) != 3 || nodes[2] != 2 {
		t.Fatalf("unexpected parsed nodes (%v, %v)", nodes, err)
	}
	badNodes, bErr := parseOptionalCSVInts("0,300")
	if bErr == nil || len(badNodes) != 0 {
		t.Fatal("expected error for out-of-range node ID 300")
	}
}

func TestClusterHAAndDAGCLIRebalance(t *testing.T) {
	env := newCLITestEnv(t)
	assertDAGPolicyFlagParser(t, env.dir)
	seedAndRunCLIRebalance(t, env)
}

func assertDAGPolicyFlagParser(t *testing.T, dir *directory.SQLDirectory) {
	t.Helper()
	pol, err := parseDAGPolicySetFlags(dir, []string{
		"--name=cli-dag",
		"--scope=global",
		"--target-nodes=0,1",
		"--copies=2",
		"--interval=30",
	})
	if err != nil {
		t.Fatalf("parseDAGPolicySetFlags failed: %v", err)
	}
	if pol.Name != "cli-dag" || len(pol.TargetNodes) != 2 {
		t.Fatalf("unexpected policy: %+v", pol)
	}
	badPol, pErr := parseDAGPolicySetFlags(dir, []string{"--name=dom", "--scope=domain"})
	if pErr == nil || badPol.Name != "" {
		t.Fatal("expected error when --domain is omitted for domain scope")
	}
}

func seedAndRunCLIRebalance(t *testing.T, env *cliTestEnv) {
	t.Helper()
	seedCLIRebalanceDomainAndUsers(t, env)
	jobs, plan, rErr := executeCLIRebalance(context.Background(), env.dir, 1)
	if rErr != nil {
		t.Fatalf("executeCLIRebalance: %v", rErr)
	}
	if !plan.NeedsRebalance || len(jobs) != 1 || jobs[0].Kind != directory.MigrationKindPodMove {
		t.Fatalf("unexpected CLI rebalance outcome: plan=%+v jobs=%+v", plan, jobs)
	}
}

func seedCLIRebalanceDomainAndUsers(t *testing.T, env *cliTestEnv) {
	t.Helper()
	if err := env.dir.UpsertServer(directory.Server{ID: 1, Name: "pod-1", Enabled: true, Weight: 100}); err != nil {
		t.Fatalf("UpsertServer(1): %v", err)
	}
	if domID, dErr := env.dir.CreateDomain("cliha.test", env.cfg.HomedirFor("cliha.test")); dErr != nil || domID <= 0 {
		t.Fatalf("CreateDomain: id=%d err=%v", domID, dErr)
	}
	users := []string{"u1@cliha.test", "u2@cliha.test", "u3@cliha.test", "u4@cliha.test"}
	for idx := range users {
		user := users[idx]
		if uid, uErr := env.dir.CreateUser(user, "Pass123!Strong", env.cfg.MaildirFor(user)); uErr != nil || uid <= 0 {
			t.Fatalf("CreateUser(%s): id=%d err=%v", user, uid, uErr)
		}
	}
}
