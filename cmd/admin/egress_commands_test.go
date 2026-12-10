package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestEgressCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-egress-pools", "show-egress-pool", "create-egress-pool",
		"update-egress-pool", "delete-egress-pool", "add-egress-ip",
		"update-egress-ip", "delete-egress-ip", "pause-egress-ip",
		"resume-egress-ip", "reset-egress-warmup", "check-egress-fcrdns",
		"set-domain-egress-pool", "set-org-egress-pool",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestCLIIntegrationEgressLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "cliegress.test")
	orgOut := env.capture(runCreateOrg, "create-org", "CLIEgressOrg")
	if !strings.Contains(orgOut, "created with id") {
		t.Fatalf("create-org unexpected output: %s", orgOut)
	}
	orgs, err := env.dir.ListOrgs()
	if err != nil || len(orgs) == 0 {
		t.Fatalf("ListOrgs: err=%v len=%d", err, len(orgs))
	}
	orgID := orgs[len(orgs)-1].ID

	poolID := exerciseCLIPoolAndIP(t, env)
	exerciseCLIEgressAssignments(t, env, poolID, orgID)
	cleanupCLIEgress(t, env, poolID, orgID)
}

func exerciseCLIPoolAndIP(t *testing.T, env *cliTestEnv) int64 {
	t.Helper()
	createOut := env.capture(runCreateEgressPool, "create-egress-pool", "cli-pool", "--desc=CLI Pool", "--default=true", "--strict-local=false")
	assertContainsAll(t, "create-egress-pool", createOut, "cli-pool", "created with id")
	listOut := env.capture(runListEgressPools, "list-egress-pools")
	assertContainsAll(t, "list-egress-pools", listOut, "cli-pool", "CLI Pool")

	pools, err := env.dir.ListEgressIPPools()
	if err != nil || len(pools) == 0 {
		t.Fatalf("ListEgressIPPools: err=%v len=%d", err, len(pools))
	}
	poolID := pools[0].ID
	pidStr := fmt.Sprintf("%d", poolID)
	env.capture(runUpdateEgressPool, "update-egress-pool", pidStr, "--desc=Updated CLI Pool")
	addOut := env.capture(runAddEgressIP, "add-egress-ip", pidStr, "198.51.100.55", "mta55.cliegress.test", "--weight=250", "--warmup=true", "--profile=standard")
	assertContainsAll(t, "add-egress-ip", addOut, "198.51.100.55")
	showOut := env.capture(runShowEgressPool, "show-egress-pool", pidStr)
	assertContainsAll(t, "show-egress-pool", showOut, "198.51.100.55", "mta55.cliegress.test")
	return poolID
}

func exerciseCLIEgressAssignments(t *testing.T, env *cliTestEnv, poolID, orgID int64) {
	t.Helper()
	pidStr := fmt.Sprintf("%d", poolID)
	detail, ok, err := env.dir.GetEgressIPPool(poolID)
	if err != nil || !ok || len(detail.IPs) == 0 {
		t.Fatalf("GetEgressIPPool: ok=%t err=%v ips=%d", ok, err, len(detail.IPs))
	}
	ipIDStr := fmt.Sprintf("%d", detail.IPs[0].ID)
	env.capture(runUpdateEgressIP, "update-egress-ip", ipIDStr, "--weight=300", "--ptr=mta55.cliegress.test")
	env.capture(runPauseEgressIP, "pause-egress-ip", ipIDStr, "maintenance")
	env.capture(runResumeEgressIP, "resume-egress-ip", ipIDStr)
	env.capture(runResetEgressWarmup, "reset-egress-warmup", ipIDStr)

	env.capture(runSetOrgEgressPool, "set-org-egress-pool", fmt.Sprintf("%d", orgID), pidStr)
	listOrgsOut := env.capture(runListOrgs, "list-orgs")
	assertContainsAll(t, "list-orgs", listOrgsOut, pidStr)

	env.capture(runSetDomainEgressPool, "set-domain-egress-pool", "cliegress.test", pidStr)
	showDomOut := env.capture(runShowDomain, "show-domain", "cliegress.test")
	assertContainsAll(t, "show-domain", showDomOut, "Egress Pool:", "cli-pool")

	env.capture(runSetDomainEgressPool, "set-domain-egress-pool", "cliegress.test", "0")
	env.capture(runSetOrgEgressPool, "set-org-egress-pool", fmt.Sprintf("%d", orgID), "0")
	env.capture(runDeleteEgressIP, "delete-egress-ip", ipIDStr)
}

func cleanupCLIEgress(t *testing.T, env *cliTestEnv, poolID, orgID int64) {
	t.Helper()
	pidStr := fmt.Sprintf("%d", poolID)
	env.capture(runDeleteEgressPool, "delete-egress-pool", pidStr)
	deleted, err := env.dir.DeleteOrg(orgID)
	if err != nil || !deleted {
		t.Fatalf("DeleteOrg: deleted=%t err=%v", deleted, err)
	}
	pools, err := env.dir.ListEgressIPPools()
	if err != nil {
		t.Fatalf("ListEgressIPPools: %v", err)
	}
	if len(pools) != 0 {
		t.Fatalf("expected 0 pools after cleanup, got %+v", pools)
	}
}
