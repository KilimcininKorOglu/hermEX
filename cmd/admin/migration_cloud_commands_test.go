package main

import (
	"strings"
	"testing"
)

func TestCLICloudMigrationCommandsRegistered(t *testing.T) {
	want := []string{
		"list-migration-endpoints",
		"show-migration-endpoint",
		"create-migration-endpoint",
		"update-migration-endpoint",
		"delete-migration-endpoint",
		"test-migration-endpoint",
		"list-migration-batches",
		"show-migration-batch",
		"create-migration-batch",
		"start-cloud-migration",
		"trigger-migration-delta",
		"trigger-migration-cutover",
		"trigger-migration-batch-delta",
		"trigger-migration-batch-cutover",
		"pause-migration-batch",
		"resume-migration-batch",
		"cancel-migration-batch",
		"delete-migration-batch",
	}
	for _, name := range want {
		if _, ok := lookup(name); !ok {
			t.Errorf("CLI command %q is not registered", name)
		}
	}
}

func TestCLICloudMigrationLifecycle(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "cloudcli.test")
	env.capture(runCreateUser, "create-user", "alice@cloudcli.test", "StrongPass123!", "--name=Alice")

	runCLICmd(t, env, "create-migration-endpoint",
		"--name=M365-CLI", "--provider=m365_graph", "--domain=cloudcli.test",
		"--tenant-id=ten-1", "--client-id=cid-1", "--client-secret=cli-secret-val", "--auth-mode=client_credentials")

	listEP := env.capture(runListMigrationEndpoints, "list-migration-endpoints", "--domain=cloudcli.test")
	assertContainsAll(t, "list-migration-endpoints", listEP, "M365-CLI", "m365_graph")

	showEP := env.capture(runShowMigrationEndpoint, "show-migration-endpoint", "1")
	assertContainsAll(t, "show-migration-endpoint", showEP, `"client_secret_set": true`)
	if strings.Contains(showEP, "cli-secret-val") {
		t.Fatalf("show-migration-endpoint leaked secret: %s", showEP)
	}

	runCLICmd(t, env, "update-migration-endpoint", "1", "--name=M365-CLI-V2")
	runCLICmd(t, env, "create-migration-batch", "--name=CLI-Wave-1", "--endpoint-id=1", "--sync-interval=30", "--dry-run", "--map=alice@old.test:alice@cloudcli.test")
	listB := env.capture(runListMigrationBatches, "list-migration-batches", "--domain=cloudcli.test")
	assertContainsAll(t, "list-migration-batches", listB, "CLI-Wave-1")

	showB := env.capture(runShowMigrationBatch, "show-migration-batch", "1")
	assertContainsAll(t, "show-migration-batch", showB, "alice@cloudcli.test")

	runCLICmd(t, env, "pause-migration-batch", "1")
	runCLICmd(t, env, "resume-migration-batch", "1")
	runCLICmd(t, env, "trigger-migration-batch-cutover", "1", "--cutover-at=1999999999")
	runCLICmd(t, env, "cancel-migration-batch", "1")
	runCLICmd(t, env, "delete-migration-batch", "1")

	runCLICmd(t, env, "start-cloud-migration", "--endpoint-id=1", "--source-user=alice@old.test", "--email=alice@cloudcli.test", "--dry-run")
	runCLICmd(t, env, "start-imap-migration", "--email=alice@cloudcli.test", "--host=imap.src.test", "--user=alice@src.test", "--auth-mode=xoauth2", "--access-token=tok-cli-secret", "--sync-interval=15", "--dry-run")

	jobsOut := env.capture(runListMigrations, "list-migrations", "--limit=10")
	if strings.Contains(jobsOut, "tok-cli-secret") {
		t.Fatalf("list-migrations leaked OAuth token: %s", jobsOut)
	}
	assertContainsAll(t, "list-migrations", jobsOut, "alice@cloudcli.test")

	runCLICmd(t, env, "cancel-migration", "2")
	runCLICmd(t, env, "cancel-migration", "3")
	runCLICmd(t, env, "delete-migration-endpoint", "1")
}
