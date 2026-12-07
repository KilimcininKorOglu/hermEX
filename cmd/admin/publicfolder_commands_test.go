package main

import (
	"testing"

	"hermex/internal/mapi"
)

func TestPublicFolderCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-public-folders", "create-public-folder", "rename-public-folder",
		"delete-public-folder", "grant-public-folder", "revoke-public-folder",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseFolderRights(t *testing.T) {
	cases := []struct {
		input string
		want  uint32
	}{
		{"owner", mapi.RightsOwner},
		{"Editor", mapi.RightsEditor},
		{"author", mapi.RightsAuthor},
		{"Reviewer", mapi.RightsReviewer},
		{"contributor", mapi.RightsContributor},
		{"none", mapi.RightsNone},
		{"0x400", 0x400},
	}
	for idx := range cases {
		c := cases[idx]
		got, err := parseFolderRights(c.input)
		if err != nil {
			t.Fatalf("parseFolderRights(%q) failed: %v", c.input, err)
		}
		if got != c.want {
			t.Errorf("parseFolderRights(%q) = %d, want %d", c.input, got, c.want)
		}
	}
	if rights, err := parseFolderRights("invalid-right"); err == nil || rights != 0 {
		t.Error("parseFolderRights should fail on invalid right")
	}
}

func TestFormatRightsLevel(t *testing.T) {
	if got := formatRightsLevel(mapi.RightsOwner); got != "Owner" {
		t.Errorf("formatRightsLevel(Owner) = %q, want Owner", got)
	}
	if got := formatRightsLevel(mapi.RightsNone); got != "None" {
		t.Errorf("formatRightsLevel(None) = %q, want None", got)
	}
	if got := formatRightsLevel(0x12345); got != "Custom (0x12345)" {
		t.Errorf("formatRightsLevel(0x12345) = %q, want Custom (0x12345)", got)
	}
}

func TestParseCreatePublicFolderArgsValid(t *testing.T) {
	dom, name, parent, err := parseCreatePublicFolderArgs([]string{"create-public-folder", "LOCAL.TEST", "News"})
	if err != nil || dom != "local.test" || name != "News" || parent != nil {
		t.Fatalf("top-level parse = (%q, %q, %v, %v)", dom, name, parent, err)
	}
	dom, name, parent, err = parseCreatePublicFolderArgs([]string{"create-public-folder", "local.test", "Sub", "--parent=42"})
	if err != nil || dom != "local.test" || name != "Sub" || parent == nil || *parent != 42 {
		t.Fatalf("subfolder parse = (%q, %q, %v, %v)", dom, name, parent, err)
	}
}

func TestParseCreatePublicFolderArgsErrors(t *testing.T) {
	badInputs := [][]string{
		{"create-public-folder", "local.test", "Sub", "--parent=abc"},
		{"create-public-folder", "local.test", "Sub", "--parent=0"},
		{"create-public-folder", "local.test", "Sub", "--other=1"},
	}
	for _, args := range badInputs {
		if _, _, _, err := parseCreatePublicFolderArgs(args); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}
