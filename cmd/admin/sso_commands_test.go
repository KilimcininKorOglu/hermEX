package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestSSOCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-sso-providers", "create-sso-provider", "update-sso-provider", "delete-sso-provider",
		"import-sso-metadata", "rotate-sso-sp-key",
		"list-sso-bindings", "bind-sso-domain", "update-sso-binding", "delete-sso-binding",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name || cmd.run == nil {
			t.Errorf("lookup(%q) = (%+v, %v), want registered command", name, cmd, ok)
		}
	}
}

func TestApplySSOProviderFlags(t *testing.T) {
	var p directory.SSOProvider
	args := []string{
		"--slug=keycloak", "--name=Keycloak SSO", "--type=saml2",
		"--idp-entity-id=https://idp.example.com/realms/mail/protocol/saml",
		"--sso-url=https://idp.example.com/realms/mail/protocol/saml",
		"--slo-url=https://idp.example.com/realms/mail/protocol/saml/slo",
		"--email-attr=email", "--webmail=on", "--admin=on",
		"--enforce-local-2fa=off", "--disable-password-login=on",
		"--sign-requests=on", "--want-assertions-signed=on", "--enabled=on",
	}
	for idx := range args {
		if err := applySSOProviderFlag(args[idx], &p); err != nil {
			t.Fatalf("applySSOProviderFlag[%d](%q): %v", idx, args[idx], err)
		}
	}
	assertParsedSSOProvider(t, p)
	if err := applySSOProviderFlag("--unknown-flag=1", &p); err == nil {
		t.Error("expected error on unknown SSO flag")
	}
	if err := applySSOProviderFlag("--admin=maybe", &p); err == nil {
		t.Error("expected error on invalid boolean flag")
	}
}

func assertParsedSSOProvider(t *testing.T, p directory.SSOProvider) {
	t.Helper()
	if p.Slug != "keycloak" || p.ProviderType != "saml2" || !p.WebmailEnabled {
		t.Fatalf("unexpected basic/saml fields: %+v", p)
	}
	if !p.AdminEnabled || !p.DisablePasswordLogin || p.EnforceLocal2FA {
		t.Fatalf("unexpected toggle fields: %+v", p)
	}
}

func TestApplySSOBindingFlags(t *testing.T) {
	b := directory.SSODomainBinding{ProviderID: 3}
	if err := applySSOBindingFlag("--enforce-sso=on", &b); err != nil || !b.EnforceSSO {
		t.Errorf("enforce-sso=on = (%v, %v)", b.EnforceSSO, err)
	}
	if err := applySSOBindingFlag("--enabled=off", &b); err != nil || b.Enabled {
		t.Errorf("enabled=off = (%v, %v)", b.Enabled, err)
	}
	if err := applySSOBindingFlag("--provider-id=7", &b); err != nil || b.ProviderID != 7 {
		t.Errorf("provider-id=7 = (%d, %v)", b.ProviderID, err)
	}
	if err := applySSOBindingFlag("--bad-flag=1", &b); err == nil {
		t.Error("expected error on unknown binding flag")
	}
}
