package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestGroupCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-aliases", "delete-alias", "list-mlists", "create-mlist",
		"show-mlist", "set-mlist-members", "set-mlist-senders",
		"delete-mlist", "list-rooms", "create-room", "delete-room",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestPrintAliasListFilter(t *testing.T) {
	aliases := []directory.AliasInfo{
		{ID: 1, Alias: "info@acme.test", Main: "alice@acme.test"},
		{ID: 2, Alias: "sales@other.test", Main: "bob@other.test"},
	}
	printAliasList(aliases, "acme.test")
	printAliasList(aliases, "")
	printAliasList([]directory.AliasInfo{}, "")
}

func TestPrintMListTable(t *testing.T) {
	lists := []directory.MListInfo{
		{ID: 1, Listname: "all@acme.test", Owner: "admin@acme.test", LDAPMastered: false},
	}
	printMListTable(lists)
	printMListTable([]directory.MListInfo{})
}
