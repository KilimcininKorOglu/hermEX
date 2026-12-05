package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestServerCommandsRegisteredAndArgs(t *testing.T) {
	for _, name := range []string{"list-servers", "show-server", "create-server", "update-server", "delete-server"} {
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
	assertBadServerNodeIDs(t)
	assertValidAndInvalidServerFlags(t)
}

func assertBadServerNodeIDs(t *testing.T) {
	t.Helper()
	if _, err := parseServerNodeID("256"); err == nil {
		t.Fatal("expected 256 to fail")
	}
	if _, err := parseServerNodeID("-1"); err == nil {
		t.Fatal("expected -1 to fail")
	}
}

func assertValidAndInvalidServerFlags(t *testing.T) {
	t.Helper()
	srv := directory.Server{ID: 2, Name: "pod2", Enabled: true, Weight: 100}
	err := applyServerFlagArgs(&srv, []string{
		"--hostname=pod2.internal", "--http-url=https://pod2.internal:8080",
		"--imap=pod2.internal:143", "--weight=250", "--default=on", "--notes=eu",
	})
	if err != nil {
		t.Fatalf("applyServerFlagArgs: %v", err)
	}
	if srv.Hostname != "pod2.internal" || srv.Weight != 250 || !srv.IsDefault || srv.Notes != "eu" {
		t.Fatalf("unexpected srv after flags: %+v", srv)
	}
	if badErr := applyServerFlagArgs(&srv, []string{"--bogus=1"}); badErr == nil {
		t.Fatal("expected unknown server flag to fail")
	}
}

func TestCLIServersCRUDAndSetDomainHomeserver(t *testing.T) {
	env := newCLITestEnv(t)
	env.capture(runCreateDomain, "create-domain", "clicluster.test")
	env.capture(runCreateServer, "create-server", "2", "pod-2", "--hostname=pod2.internal", "--http-url=https://pod2.internal:8080", "--default=on")
	listOut := env.capture(runListServers, "list-servers")
	assertContainsAll(t, "list-servers", listOut, "pod-2", "pod2.internal")
	showOut := env.capture(runShowServer, "show-server", "2")
	assertContainsAll(t, "show-server", showOut, `"id": 2`, `"name": "pod-2"`)

	setOut := env.capture(runSetDomainHomeserver, "set-domain-homeserver", "clicluster.test", "2")
	assertContainsAll(t, "set-domain-homeserver", setOut, "clicluster.test", "2")
	domShow := env.capture(runShowDomain, "show-domain", "clicluster.test")
	assertContainsAll(t, "show-domain", domShow, "Homeserver:       2")

	env.capture(runSetDomainHomeserver, "set-domain-homeserver", "clicluster.test", "0")
	delOut := env.capture(runDeleteServer, "delete-server", "2")
	assertContainsAll(t, "delete-server", delOut, "server 2 deleted")
	if srv, ok, err := env.dir.GetServer(2); err != nil || ok {
		t.Fatalf("GetServer(2) after delete-server: srv=%+v ok=%v err=%v", srv, ok, err)
	}
}
