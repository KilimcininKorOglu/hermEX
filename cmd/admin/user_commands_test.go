package main

import (
	"testing"

	"hermex/internal/objectstore"
)

func TestUserCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-users", "show-user", "delete-user", "update-user",
		"set-quota", "set-forward", "set-oof", "set-altnames",
		"set-send-as", "set-send-on-behalf", "set-store-owners",
		"set-user-hide", "list-devices", "wipe-device",
		"user-quarantine", "revoke-admin",
		"set-user-status", "set-user-aliases",
		"set-user-spam-threshold", "set-user-syncpolicy",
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
	if got := userStatusLabel(4); got != "shared" {
		t.Errorf("userStatusLabel(4) = %q, want shared", got)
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

func TestParseUserUpdateOptions(t *testing.T) {
	opts, err := parseUserUpdateOptions([]string{"--name=Alice Smith", "--status=suspended", "--web=off", "--lang=tr"})
	if err != nil {
		t.Fatalf("parseUserUpdateOptions failed: %v", err)
	}
	if opts.displayName != "Alice Smith" || opts.status == nil || *opts.status != 1 {
		t.Errorf("parseUserUpdateOptions name/status = (%q, %v)", opts.displayName, opts.status)
	}
	if opts.web == nil || *opts.web {
		t.Errorf("parseUserUpdateOptions web = %v, want false", opts.web)
	}
	if opts.lang == nil || *opts.lang != "tr" {
		t.Errorf("parseUserUpdateOptions lang = %v, want tr", opts.lang)
	}
}

func TestParseUserSharedAndBadOptions(t *testing.T) {
	sharedOpts, err := parseUserUpdateOptions([]string{"--shared"})
	if err != nil || sharedOpts.status == nil || *sharedOpts.status != 4 {
		t.Errorf("parseUserUpdateOptions --shared = (%v, %v)", sharedOpts.status, err)
	}
	if bad, err := parseUserUpdateOptions([]string{"--status=bogus"}); err == nil {
		t.Errorf("expected error for bogus status, got %v", bad)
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

func TestParseQuotaAndHideFlags(t *testing.T) {
	var q objectstore.QuotaLimits
	if err := parseQuotaFlag("--send=50M", &q); err != nil || q.SendKB != 50*1024 {
		t.Errorf("parseQuotaFlag send failed: %v, %d", err, q.SendKB)
	}
	var mask uint32
	if err := parseUserHideFlag("--gal=on", &mask); err != nil || mask != 0x01 {
		t.Errorf("parseUserHideFlag gal failed: %v, 0x%x", err, mask)
	}
	if err := parseUserHideFlag("--anr=on", &mask); err != nil || mask != 0x09 {
		t.Errorf("parseUserHideFlag anr failed: %v, 0x%x", err, mask)
	}
}

func TestParseOOFFlags(t *testing.T) {
	var oof objectstore.OOFSettings
	if err := parseOOFFlag("--internal-subject=Away", &oof); err != nil || oof.InternalSubject != "Away" {
		t.Errorf("parseOOFFlag subject failed: %v", err)
	}
	if err := parseOOFFlag("--known-only=on", &oof); err != nil || oof.ExternalAudience != 1 {
		t.Errorf("parseOOFFlag known-only failed: %v, %d", err, oof.ExternalAudience)
	}
}
