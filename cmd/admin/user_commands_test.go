package main

import (
	"testing"

	"hermex/internal/directory"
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
	dest, fType, _, err := parseForwardArgs([]string{"boss@example.com", "--keep-copy"})
	if err != nil || dest != "boss@example.com" || fType != 0 {
		t.Errorf("parseForwardArgs with keep-copy = (%s, %d, %v)", dest, fType, err)
	}
	dest2, fType2, _, err2 := parseForwardArgs([]string{"boss@example.com"})
	if err2 != nil || dest2 != "boss@example.com" || fType2 != 1 {
		t.Errorf("parseForwardArgs redirect only = (%s, %d, %v)", dest2, fType2, err2)
	}
	dest3, fType3, _, err3 := parseForwardArgs([]string{"off"})
	if err3 != nil || dest3 != "" || fType3 != 1 {
		t.Errorf("parseForwardArgs off = (%s, %d, %v)", dest3, fType3, err3)
	}
}

func TestParseForwardArgsRejectsInvalid(t *testing.T) {
	for _, bad := range [][]string{{"boss@example.com", "--keep"}, {"a@b.c", "d@e.f"}} {
		if d, ft, _, bErr := parseForwardArgs(bad); bErr == nil {
			t.Errorf("parseForwardArgs(%v) = (%q, %d), want error", bad, d, ft)
		}
	}
}

func TestParseUserUpdateOptions(t *testing.T) {
	opts, err := parseUserUpdateOptions([]string{"--name=Alice Smith", "--status=suspended", "--web=off", "--lang=tr"})
	if err != nil {
		t.Fatalf("parseUserUpdateOptions failed: %v", err)
	}
	if opts.displayName == nil || *opts.displayName != "Alice Smith" || opts.status == nil || *opts.status != 1 {
		t.Errorf("parseUserUpdateOptions name/status = (%v, %v)", opts.displayName, opts.status)
	}
	if opts.web == nil || *opts.web || opts.lang == nil || *opts.lang != "tr" {
		t.Errorf("parseUserUpdateOptions web/lang = (%v, %v)", opts.web, opts.lang)
	}
}

func TestParseUserUpdateOptionsClearName(t *testing.T) {
	clearOpts, err := parseUserUpdateOptions([]string{"--name="})
	if err != nil || clearOpts.displayName == nil || *clearOpts.displayName != "" || !clearOpts.hasAny() {
		t.Errorf("parseUserUpdateOptions clear name failed: %+v, err=%v", clearOpts, err)
	}
	var empty userUpdateOpts
	if empty.hasAny() {
		t.Error("empty userUpdateOpts.hasAny() should be false")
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

func TestParseWipeActionRejectsInvalid(t *testing.T) {
	act, err := parseWipeAction(nil)
	if err != nil || act != "wipe" {
		t.Fatalf("default action = (%q, %v), want wipe", act, err)
	}
	act, err = parseWipeAction([]string{"--cancel"})
	if err != nil || act != "cancel" {
		t.Fatalf("cancel action = (%q, %v), want cancel", act, err)
	}
	for _, bad := range [][]string{{"--cancle"}, {"--cancel", "--delete"}} {
		if got, bErr := parseWipeAction(bad); bErr == nil {
			t.Errorf("parseWipeAction(%v) = %q, want error", bad, got)
		}
	}
}

func TestResolveUserHideMaskStrict(t *testing.T) {
	m, err := resolveUserHideMask(nil, "a@b.c", []string{"yes"})
	if err != nil || m != 0x01 {
		t.Fatalf("resolveUserHideMask yes = (0x%x, %v), want 0x01", m, err)
	}
	for _, bad := range [][]string{{"maybe"}, {"on", "--gal=off"}} {
		if got, bErr := resolveUserHideMask(nil, "a@b.c", bad); bErr == nil {
			t.Errorf("resolveUserHideMask(%v) = 0x%x, want error", bad, got)
		}
	}
}

func TestApplyQuotaArgsCombined(t *testing.T) {
	var q objectstore.QuotaLimits
	if err := applyQuotaArgs([]string{"1G", "--send=50M"}, &q); err != nil {
		t.Fatalf("applyQuotaArgs failed: %v", err)
	}
	if q.StorageKB != 1024*1024 || q.SendKB != 50*1024 {
		t.Errorf("quota = %+v, want StorageKB=%d SendKB=%d", q, 1024*1024, 50*1024)
	}
	if err := applyQuotaArgs([]string{"1G", "bogus"}, &q); err == nil {
		t.Error("applyQuotaArgs should reject trailing positional arg")
	}
}

func TestParseUserGivenSurnameOptions(t *testing.T) {
	for _, args := range [][]string{
		{"--givenname=Alice", "--surname=Kaya"},
		{"--first-name=Alice", "--last-name=Kaya"},
	} {
		opts, err := parseUserUpdateOptions(args)
		if err != nil {
			t.Fatalf("parseUserUpdateOptions(%v) failed: %v", args, err)
		}
		if opts.givenName == nil || *opts.givenName != "Alice" || opts.surname == nil || *opts.surname != "Kaya" {
			t.Errorf("parseUserUpdateOptions(%v) = (%v, %v), want Alice Kaya", args, opts.givenName, opts.surname)
		}
		if !opts.hasAny() {
			t.Errorf("parseUserUpdateOptions(%v) hasAny = false", args)
		}
	}
}

func TestValidateCreateUserContact(t *testing.T) {
	for _, bad := range [][]string{nil, {"--givenname=Alice"}, {"--surname=Kaya"}} {
		opts, err := parseUserUpdateOptions(bad)
		if err != nil {
			t.Fatalf("parseUserUpdateOptions(%v): %v", bad, err)
		}
		if props, cErr := validateCreateUserContact(opts); cErr == nil {
			t.Errorf("validateCreateUserContact(%v) = %v, want error", bad, props)
		}
	}

	opts, err := parseUserUpdateOptions([]string{"--givenname=Alice", "--surname=Kaya"})
	if err != nil {
		t.Fatalf("parseUserUpdateOptions: %v", err)
	}
	props, err := validateCreateUserContact(opts)
	if err != nil {
		t.Fatalf("validateCreateUserContact failed: %v", err)
	}
	if props[directory.PropDisplayName] != "Alice Kaya" ||
		props[directory.PropGivenName] != "Alice" ||
		props[directory.PropSurname] != "Kaya" {
		t.Fatalf("unexpected props: %v", props)
	}
}
