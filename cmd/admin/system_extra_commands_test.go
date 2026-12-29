package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSystemExtraCommandsRegistered(t *testing.T) {
	expected := []string{
		"show-system-settings",
		"set-default-syncpolicy", "set-defaults", "set-fetch-policy", "set-log-spill",
		"set-spam-retention", "set-mail-report-retention", "set-dmarc-sending", "set-tlsrpt-sending",
		"show-mail-report", "list-health-targets", "delete-health-target",
		"list-all-devices", "device-inventory", "taskq-status", "list-mailbox-failures",
		"set-autoreply-settings", "set-relay-settings", "set-digest-settings", "set-size-limits",
		"list-sieve-global-scripts", "set-sieve-global-script", "delete-sieve-global-script",
		"set-domain-spam-threshold", "activate-dkim", "delete-dkim",
		"update-org", "set-mlist-owner",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name {
			t.Errorf("lookup(%q) failed", name)
		}
	}
}

func TestParseGlobalDefaultFlags(t *testing.T) {
	var cd directory.CreateDefaults
	for idx, arg := range []string{"--max-users=100", "--quota=512", "--lang=tr", "--web=on", "--eas=off"} {
		if err := parseGlobalDefaultFlag(arg, &cd); err != nil {
			t.Fatalf("parseGlobalDefaultFlag[%d](%q) failed: %v", idx, arg, err)
		}
	}
	if cd.Domain.MaxUser != 100 || cd.User.StorageKB == nil || *cd.User.StorageKB != 512*1024 {
		t.Errorf("unexpected CreateDefaults domain/quota: %+v", cd)
	}
	if cd.User.Web == nil || !*cd.User.Web {
		t.Errorf("unexpected CreateDefaults web flag: %+v", cd.User)
	}
}

func TestParseSizeLimitFlags(t *testing.T) {
	var sl directory.SizeLimits
	if err := parseSizeLimitFlag("--imap-literal-mb=50", &sl); err != nil || sl.IMAPLiteralBytes != 50*1024*1024 {
		t.Errorf("parseSizeLimitFlag mb failed: %v, %d", err, sl.IMAPLiteralBytes)
	}
	if err := parseSizeLimitFlag("--smtp-line-bytes=1024", &sl); err != nil || sl.SMTPCommandLineBytes != 1024 {
		t.Errorf("parseSizeLimitFlag line failed: %v, %d", err, sl.SMTPCommandLineBytes)
	}
	if err := parseSizeLimitFlag("--imap-literal-mb=0", &sl); err != nil || sl.IMAPLiteralBytes != 0 {
		t.Errorf("parseSizeLimitFlag reset to 0 failed: %v, %d", err, sl.IMAPLiteralBytes)
	}
	if err := parseSizeLimitFlag("--imap-literal-mb=-1", &sl); err == nil {
		t.Error("parseSizeLimitFlag should fail on negative MB")
	}
}

func TestParseSizeLimitMessageLimitFlags(t *testing.T) {
	var sl directory.SizeLimits
	if err := parseSizeLimitFlag("--imap-message-limit=1000", &sl); err != nil || sl.IMAPMessageLimit != 1000 {
		t.Errorf("parseSizeLimitFlag message limit failed: %v, %d", err, sl.IMAPMessageLimit)
	}
	if err := parseSizeLimitFlag("--imap-message-limit=0", &sl); err != nil || sl.IMAPMessageLimit != 0 {
		t.Errorf("parseSizeLimitFlag message limit reset failed: %v, %d", err, sl.IMAPMessageLimit)
	}
	if err := parseSizeLimitFlag("--imap-message-limit=-1", &sl); err == nil {
		t.Error("parseSizeLimitFlag should fail on negative message limit")
	}
}

func TestParseSizeLimitBoolFlags(t *testing.T) {
	var sl directory.SizeLimits
	if err := parseSizeLimitFlag("--imap-literal-plus=on", &sl); err != nil || !sl.IMAPLiteralPlus {
		t.Errorf("parseSizeLimitFlag literal-plus=on failed: %v, %v", err, sl.IMAPLiteralPlus)
	}
	if err := parseSizeLimitFlag("--imap-literal-plus=off", &sl); err != nil || sl.IMAPLiteralPlus {
		t.Errorf("parseSizeLimitFlag literal-plus=off failed: %v, %v", err, sl.IMAPLiteralPlus)
	}
	if err := parseSizeLimitFlag("--imap-literal-plus=maybe", &sl); err == nil {
		t.Error("parseSizeLimitFlag should fail on invalid boolean")
	}
}

func TestValidateDigestSettingsAndDefaultAliases(t *testing.T) {
	if err := validateDigestSettings(directory.DigestSettings{Enabled: true, IntervalHours: 24, BaseURL: "https://mail.example.com"}); err != nil {
		t.Fatalf("valid digest settings failed: %v", err)
	}
	for _, bad := range []directory.DigestSettings{
		{Enabled: true, IntervalHours: 24, BaseURL: ""},
		{Enabled: true, IntervalHours: 24, BaseURL: "ftp://mail.example.com"},
		{Enabled: false, IntervalHours: 0, BaseURL: ""},
	} {
		if err := validateDigestSettings(bad); err == nil {
			t.Errorf("validateDigestSettings(%+v) should fail", bad)
		}
	}

	var cd directory.CreateDefaults
	for _, arg := range []string{"--storage-mb=20", "--receive-mb=5", "--send-mb=10"} {
		if err := parseGlobalDefaultFlag(arg, &cd); err != nil {
			t.Fatalf("parseGlobalDefaultFlag(%q) failed: %v", arg, err)
		}
	}
	if *cd.User.StorageKB != 20*1024 || *cd.User.ReceiveKB != 5*1024 || *cd.User.SendKB != 10*1024 {
		t.Errorf("quota aliases = (%d, %d, %d)", *cd.User.StorageKB, *cd.User.ReceiveKB, *cd.User.SendKB)
	}
}
