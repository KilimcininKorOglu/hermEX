package main

import (
	"testing"
)

func TestOrgCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-orgs", "create-org", "delete-org", "attach-org-domain", "detach-org-domain",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}
