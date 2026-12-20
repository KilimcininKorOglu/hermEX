package main

import (
	"testing"
)

func TestSMIMEGatewayCLICommandsRegistered(t *testing.T) {
	want := []string{
		"list-smime-issuers",
		"create-smime-issuer",
		"update-smime-issuer",
		"delete-smime-issuer",
		"list-smime-user-certs",
		"enroll-smime-user",
		"list-gateway-encryption-rules",
		"create-gateway-encryption-rule",
		"update-gateway-encryption-rule",
		"delete-gateway-encryption-rule",
		"list-gateway-partner-keys",
		"upsert-gateway-partner-key",
		"delete-gateway-partner-key",
		"list-gateway-encryption-events",
	}
	present := map[string]bool{}
	for _, cmd := range commands {
		present[cmd.name] = true
	}
	for _, cmd := range smimeGatewayCommands {
		if cmd.minArgs < 1 || cmd.maxArgs < cmd.minArgs {
			t.Fatalf("command %s has incoherent arity bounds [%d, %d]", cmd.name, cmd.minArgs, cmd.maxArgs)
		}
	}
	for _, name := range want {
		if !present[name] {
			t.Fatalf("missing CLI command %s", name)
		}
	}
}

func TestParseSMIMEStatusFlags(t *testing.T) {
	domID, status, limit, err := parseSMIMEStatusFlags([]string{"list-smime-user-certs", "--domain-id=3", "--status=active", "--limit=25"})
	if err != nil || domID != 3 || status != "active" || limit != 25 {
		t.Fatalf("unexpected status flags: dom=%d status=%q limit=%d err=%v", domID, status, limit, err)
	}
	if _, _, _, uerr := parseSMIMEStatusFlags([]string{"cmd", "--bogus=1"}); uerr == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestParseEnrollAndPartnerKeyFlags(t *testing.T) {
	profID, force, err := parseEnrollFlags([]string{"--profile-id=9", "--force"})
	if err != nil || profID != 9 || !force {
		t.Fatalf("unexpected enroll flags: prof=%d force=%v err=%v", profID, force, err)
	}
	if _, err := parseRequiredCLIInt64("0"); err == nil {
		t.Fatal("expected error for id=0")
	}
	kdom, kind, err := parsePartnerKeyFlags([]string{"cmd", "--domain-id=2", "--kind=smime_cert"})
	if err != nil || kdom != 2 || kind != "smime_cert" {
		t.Fatalf("unexpected partner key flags: dom=%d kind=%q err=%v", kdom, kind, err)
	}
}
