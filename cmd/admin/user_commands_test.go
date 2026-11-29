package main

import (
	"testing"
)

func TestUserCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-users", "show-user", "delete-user", "update-user",
		"set-quota", "set-forward", "set-oof", "set-altnames",
		"set-send-as", "set-send-on-behalf", "set-store-owners",
		"set-user-hide", "list-devices", "wipe-device",
		"user-quarantine", "revoke-admin",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestUserStatusLabel(t *testing.T) {
	if got := userStatusLabel(0); got != "active" {
		t.Errorf("userStatusLabel(0) = %q, want active", got)
	}
	if got := userStatusLabel(1); got != "suspended" {
		t.Errorf("userStatusLabel(1) = %q, want suspended", got)
	}
}

func TestParseSizeToKB(t *testing.T) {
	testCases := []struct {
		input string
		want  int64
	}{
		{"1024", 1024},
		{"512K", 512},
		{"500M", 500 * 1024},
		{"2G", 2 * 1024 * 1024},
	}
	for idx := range testCases {
		tc := testCases[idx]
		got, err := parseSizeToKB(tc.input)
		if err != nil || got != tc.want {
			t.Errorf("parseSizeToKB(%q) = (%d, %v), want %d", tc.input, got, err, tc.want)
		}
	}

	badCases := []string{"", "abc", "-5M"}
	for idx := range badCases {
		if got, err := parseSizeToKB(badCases[idx]); err == nil {
			t.Errorf("parseSizeToKB(%q) = %d, wanted error", badCases[idx], got)
		}
	}
}

func TestParseForwardArgs(t *testing.T) {
	dest, fType := parseForwardArgs([]string{"boss@example.com", "--keep-copy"})
	if dest != "boss@example.com" || fType != 0 {
		t.Errorf("parseForwardArgs with keep-copy = (%s, %d)", dest, fType)
	}

	dest2, fType2 := parseForwardArgs([]string{"boss@example.com"})
	if dest2 != "boss@example.com" || fType2 != 1 {
		t.Errorf("parseForwardArgs redirect only = (%s, %d)", dest2, fType2)
	}

	dest3, fType3 := parseForwardArgs([]string{"off"})
	if dest3 != "" || fType3 != 1 {
		t.Errorf("parseForwardArgs off = (%s, %d)", dest3, fType3)
	}
}

func TestParseUserUpdateFlags(t *testing.T) {
	name, st := parseUserUpdateFlags([]string{"--name=Alice Smith", "--status=suspended"})
	if name != "Alice Smith" || st == nil || *st != 1 {
		t.Errorf("parseUserUpdateFlags = (%q, %v)", name, st)
	}
}

func TestCleanDelegateList(t *testing.T) {
	list := cleanDelegateList([]string{"bob@example.com", "carol@example.com"})
	if len(list) != 2 {
		t.Errorf("cleanDelegateList normal = %v", list)
	}
	none := cleanDelegateList([]string{"none"})
	if len(none) != 0 {
		t.Errorf("cleanDelegateList none = %v", none)
	}
	empty := cleanDelegateList([]string{"empty"})
	if len(empty) != 0 {
		t.Errorf("cleanDelegateList empty = %v", empty)
	}
}
