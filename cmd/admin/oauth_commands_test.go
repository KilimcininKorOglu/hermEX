package main

import (
	"testing"

	"hermex/internal/directory"
)

func TestOAuthCommandsRegistered(t *testing.T) {
	expected := []string{
		"list-oauth-providers", "create-oauth-provider", "update-oauth-provider", "delete-oauth-provider",
		"list-oauth-bindings", "bind-oauth-domain", "update-oauth-binding", "delete-oauth-binding",
		"list-oauth-clients", "create-oauth-client", "update-oauth-client", "delete-oauth-client",
		"list-oauth-grants", "revoke-oauth-grant",
	}
	for idx := range expected {
		name := expected[idx]
		cmd, ok := lookup(name)
		if !ok || cmd.name != name || cmd.run == nil {
			t.Errorf("lookup(%q) = (%+v, %v), want registered command", name, cmd, ok)
		}
	}
}

func TestApplyOAuthProviderFlag(t *testing.T) {
	var p directory.OAuthProvider
	for idx, arg := range []string{
		"--name=EntraID", "--type=oidc", "--issuer=https://login.microsoftonline.com/common/v2.0",
		"--jwks-uri=https://login.microsoftonline.com/common/discovery/v2.0/keys",
		"--client-id=cid-1", "--audience=api://mail", "--username-claim=preferred_username", "--enabled=on",
	} {
		if err := applyOAuthProviderFlag(arg, &p); err != nil {
			t.Fatalf("applyOAuthProviderFlag[%d](%q): %v", idx, arg, err)
		}
	}
	if p.Name != "EntraID" || p.ProviderType != "oidc" || p.UsernameClaim != "preferred_username" || !p.Enabled {
		t.Fatalf("unexpected OAuthProvider parsed: %+v", p)
	}
	if err := applyOAuthProviderFlag("--bogus=1", &p); err == nil {
		t.Error("expected error on unknown provider flag")
	}
}

func TestApplyOAuthBindingFlag(t *testing.T) {
	b := directory.OAuthDomainBinding{ProviderID: 2}
	if err := applyOAuthBindingFlag("--use-builtin=off", &b); err != nil || b.UseBuiltin {
		t.Errorf("use-builtin=off = (%v, %v)", b.UseBuiltin, err)
	}
	if err := applyOAuthBindingFlag("--require-oauth=on", &b); err != nil || !b.RequireOAuth {
		t.Errorf("require-oauth=on = (%v, %v)", b.RequireOAuth, err)
	}
	if err := applyOAuthBindingFlag("--provider-id=0", &b); err == nil || b.ProviderID != 2 {
		t.Errorf("invalid provider-id should fail without mutating, got %+v err=%v", b, err)
	}
}

func TestApplyOAuthClientFlag(t *testing.T) {
	var cl directory.OAuthClient
	if err := applyOAuthClientFlag("--redirect-uris=http://localhost", &cl); err != nil || cl.RedirectURIs != "http://localhost" {
		t.Errorf("redirect-uris = (%q, %v)", cl.RedirectURIs, err)
	}
	if err := applyOAuthClientFlag("--public=off", &cl); err != nil || cl.IsPublic {
		t.Errorf("public=off = (%v, %v)", cl.IsPublic, err)
	}
	if err := applyOAuthClientFlag("--unknown=1", &cl); err == nil {
		t.Error("expected error on unknown client flag")
	}
}
