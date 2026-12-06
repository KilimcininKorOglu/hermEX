package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var oauthCommands = []command{
	{
		name:    "list-oauth-providers",
		note:    "list configured OAuth2/OIDC providers",
		minArgs: 0, maxArgs: 0,
		run: runListOAuthProviders,
	},
	{
		name:    "create-oauth-provider",
		args:    "[options]...",
		note:    "create OAuth2/OIDC provider: --name= --type=oidc|oauth2|builtin --issuer= [--jwks-uri=] [--introspection-url=] [--client-id=] [--client-secret=] [--audience=] [--scopes=] [--username-claim=] [--enabled=on|off]",
		minArgs: 1, maxArgs: 0,
		run: runCreateOAuthProvider,
	},
	{
		name:    "update-oauth-provider",
		args:    "<provider-id> [options]...",
		note:    "update OAuth2/OIDC provider options",
		minArgs: 2, maxArgs: 0,
		run: runUpdateOAuthProvider,
	},
	{
		name:    "delete-oauth-provider",
		args:    "<provider-id>",
		note:    "delete an OAuth2/OIDC provider and its domain bindings",
		minArgs: 2, maxArgs: 2,
		run: runDeleteOAuthProvider,
	},
	{
		name:    "list-oauth-bindings",
		args:    "[domain]",
		note:    "list domain OAuth2 bindings, optionally filtered by domain",
		minArgs: 1, maxArgs: 2,
		run: runListOAuthBindings,
	},
	{
		name:    "bind-oauth-domain",
		args:    "<provider-id> <domain> [options]...",
		note:    "bind a domain to an OAuth2 provider (--use-builtin=on|off --require-oauth=on|off --enabled=on|off)",
		minArgs: 3, maxArgs: 0,
		run: runBindOAuthDomain,
	},
	{
		name:    "update-oauth-binding",
		args:    "<binding-id> [options]...",
		note:    "update domain OAuth2 binding (--provider-id= --use-builtin=on|off --require-oauth=on|off --enabled=on|off)",
		minArgs: 2, maxArgs: 0,
		run: runUpdateOAuthBinding,
	},
	{
		name:    "delete-oauth-binding",
		args:    "<binding-id>",
		note:    "remove a domain OAuth2 binding",
		minArgs: 2, maxArgs: 2,
		run: runDeleteOAuthBinding,
	},
	{
		name:    "list-oauth-clients",
		note:    "list registered built-in OAuth2 client applications",
		minArgs: 0, maxArgs: 0,
		run: runListOAuthClients,
	},
	{
		name:    "create-oauth-client",
		args:    "<client-id> <name> [options]...",
		note:    "register OAuth2 client (--redirect-uris= --scopes= --client-secret= --public=on|off --enabled=on|off)",
		minArgs: 3, maxArgs: 0,
		run: runCreateOAuthClient,
	},
	{
		name:    "update-oauth-client",
		args:    "<id> [options]...",
		note:    "update OAuth2 client (--client-id= --name= --redirect-uris= --scopes= --client-secret= --public=on|off --enabled=on|off)",
		minArgs: 2, maxArgs: 0,
		run: runUpdateOAuthClient,
	},
	{
		name:    "delete-oauth-client",
		args:    "<id>",
		note:    "delete a registered OAuth2 client application",
		minArgs: 2, maxArgs: 2,
		run: runDeleteOAuthClient,
	},
	{
		name:    "list-oauth-grants",
		args:    "<email>",
		note:    "list active OAuth2 grants for a mailbox",
		minArgs: 2, maxArgs: 2,
		run: runListOAuthGrants,
	},
	{
		name:    "revoke-oauth-grant",
		args:    "<email> <grant-id>",
		note:    "revoke an active OAuth2 grant for a mailbox",
		minArgs: 3, maxArgs: 3,
		run: runRevokeOAuthGrant,
	},
}

func init() {
	commands = append(commands, oauthCommands...)
}

func parsePositiveID(cmdName, raw string) int64 {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid id %q", cmdName, raw)
	}
	return id
}

func applyOAuthProviderFlag(arg string, p *directory.OAuthProvider) error {
	if handled, err := applyOAuthProviderStringFlag(arg, p); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--enabled="); ok {
		b, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		p.Enabled = *b
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyOAuthProviderStringFlag(arg string, p *directory.OAuthProvider) (bool, error) {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--name=", &p.Name},
		{"--type=", &p.ProviderType},
		{"--issuer=", &p.Issuer},
		{"--auth-url=", &p.AuthorizationEndpoint},
		{"--token-url=", &p.TokenEndpoint},
		{"--jwks-uri=", &p.JWKSURI},
		{"--introspection-url=", &p.IntrospectionEndpoint},
		{"--client-id=", &p.ClientID},
		{"--client-secret=", &p.ClientSecret},
		{"--audience=", &p.Audience},
		{"--scopes=", &p.Scopes},
		{"--username-claim=", &p.UsernameClaim},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return true, nil
		}
	}
	return false, nil
}

func runListOAuthProviders(c *cmdContext) {
	list, err := c.dir.ListOAuthProviders()
	if err != nil {
		log.Fatalf("hermex-admin: list-oauth-providers: %v", err)
	}
	if len(list) == 0 {
		outln("no OAuth2 providers configured")
		return
	}
	outf("%-5s %-20s %-10s %-35s %s\n", "ID", "NAME", "TYPE", "ISSUER", "ENABLED")
	for i := range list {
		p := list[i]
		outf("%-5d %-20s %-10s %-35s %t\n", p.ID, p.Name, p.ProviderType, p.Issuer, p.Enabled)
	}
}

func runCreateOAuthProvider(c *cmdContext) {
	if len(c.args) < 2 {
		log.Fatal("hermex-admin: create-oauth-provider: provider options are required")
	}
	p := directory.OAuthProvider{ProviderType: "oidc", Enabled: true}
	for idx := range c.args[1:] {
		if err := applyOAuthProviderFlag(c.args[1+idx], &p); err != nil {
			log.Fatalf("hermex-admin: create-oauth-provider: %v", err)
		}
	}
	id, err := c.dir.CreateOAuthProvider(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-oauth-provider: %v", err)
	}
	outf("OAuth2 provider %q created with ID %d\n", p.Name, id)
}

func runUpdateOAuthProvider(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-oauth-provider: at least one option is required")
	}
	id := parsePositiveID("update-oauth-provider", c.args[1])
	p, found, err := c.dir.GetOAuthProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-provider: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-oauth-provider: provider %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := applyOAuthProviderFlag(c.args[2+idx], &p); err != nil {
			log.Fatalf("hermex-admin: update-oauth-provider: %v", err)
		}
	}
	updated, err := c.dir.UpdateOAuthProvider(p)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-provider: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-oauth-provider: provider %d not found", id)
	}
	outf("OAuth2 provider %d updated\n", id)
}

func runDeleteOAuthProvider(c *cmdContext) {
	id := parsePositiveID("delete-oauth-provider", c.args[1])
	deleted, err := c.dir.DeleteOAuthProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-oauth-provider: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-oauth-provider: provider %d not found", id)
	}
	outf("OAuth2 provider %d deleted\n", id)
}

func runListOAuthBindings(c *cmdContext) {
	var domID int64
	if len(c.args) == 2 {
		id, err := resolveDomainID(c.dir, c.args[1])
		if err != nil {
			log.Fatalf("hermex-admin: list-oauth-bindings: %v", err)
		}
		domID = id
	}
	list, err := c.dir.ListOAuthDomainBindings(domID)
	if err != nil {
		log.Fatalf("hermex-admin: list-oauth-bindings: %v", err)
	}
	if len(list) == 0 {
		outln("no OAuth2 domain bindings configured")
		return
	}
	outf("%-5s %-25s %-20s %-8s %-8s %s\n", "ID", "DOMAIN", "PROVIDER", "BUILTIN", "REQUIRE", "ENABLED")
	for i := range list {
		b := list[i]
		outf("%-5d %-25s %-20s %-8t %-8t %t\n", b.ID, b.Domain, b.ProviderName, b.UseBuiltin, b.RequireOAuth, b.Enabled)
	}
}

func applyOAuthBindingFlag(arg string, b *directory.OAuthDomainBinding) error {
	switch {
	case strings.HasPrefix(arg, "--provider-id="):
		pid, err := strconv.ParseInt(strings.TrimPrefix(arg, "--provider-id="), 10, 64)
		if err != nil || pid <= 0 {
			return fmt.Errorf("invalid provider-id %q", arg)
		}
		b.ProviderID = pid
	case strings.HasPrefix(arg, "--use-builtin="):
		return assignOnOff(arg, "--use-builtin=", &b.UseBuiltin)
	case strings.HasPrefix(arg, "--require-oauth="):
		return assignOnOff(arg, "--require-oauth=", &b.RequireOAuth)
	case strings.HasPrefix(arg, "--enabled="):
		return assignOnOff(arg, "--enabled=", &b.Enabled)
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func assignOnOff(arg, prefix string, dst *bool) error {
	val, err := parseOnOffFlag(strings.TrimPrefix(arg, prefix))
	if err != nil {
		return err
	}
	*dst = *val
	return nil
}

func runBindOAuthDomain(c *cmdContext) {
	provID := parsePositiveID("bind-oauth-domain", c.args[1])
	domID, err := resolveDomainID(c.dir, c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: bind-oauth-domain: %v", err)
	}
	b := directory.OAuthDomainBinding{DomainID: domID, ProviderID: provID, UseBuiltin: true, Enabled: true}
	for idx := range c.args[3:] {
		if err := applyOAuthBindingFlag(c.args[3+idx], &b); err != nil {
			log.Fatalf("hermex-admin: bind-oauth-domain: %v", err)
		}
	}
	id, err := c.dir.BindOAuthDomain(b)
	if err != nil {
		log.Fatalf("hermex-admin: bind-oauth-domain: %v", err)
	}
	outf("domain %s bound to OAuth2 provider %d with binding ID %d\n", c.args[2], provID, id)
}

func runUpdateOAuthBinding(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-oauth-binding: at least one option is required")
	}
	id := parsePositiveID("update-oauth-binding", c.args[1])
	b, found, err := c.dir.GetOAuthDomainBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-binding: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-oauth-binding: binding %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := applyOAuthBindingFlag(c.args[2+idx], &b); err != nil {
			log.Fatalf("hermex-admin: update-oauth-binding: %v", err)
		}
	}
	updated, err := c.dir.UpdateOAuthDomainBinding(b)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-binding: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-oauth-binding: binding %d not found", id)
	}
	outf("OAuth2 binding %d updated\n", id)
}

func runDeleteOAuthBinding(c *cmdContext) {
	id := parsePositiveID("delete-oauth-binding", c.args[1])
	deleted, err := c.dir.DeleteOAuthDomainBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-oauth-binding: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-oauth-binding: binding %d not found", id)
	}
	outf("OAuth2 binding %d deleted\n", id)
}

func applyOAuthClientFlag(arg string, cl *directory.OAuthClient) error {
	switch {
	case strings.HasPrefix(arg, "--client-id="):
		cl.ClientID = strings.TrimPrefix(arg, "--client-id=")
	case strings.HasPrefix(arg, "--name="):
		cl.Name = strings.TrimPrefix(arg, "--name=")
	case strings.HasPrefix(arg, "--client-secret="):
		cl.ClientSecret = strings.TrimPrefix(arg, "--client-secret=")
	case strings.HasPrefix(arg, "--redirect-uris="):
		cl.RedirectURIs = strings.TrimPrefix(arg, "--redirect-uris=")
	case strings.HasPrefix(arg, "--scopes="):
		cl.Scopes = strings.TrimPrefix(arg, "--scopes=")
	case strings.HasPrefix(arg, "--public="):
		return assignOnOff(arg, "--public=", &cl.IsPublic)
	case strings.HasPrefix(arg, "--enabled="):
		return assignOnOff(arg, "--enabled=", &cl.Enabled)
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runListOAuthClients(c *cmdContext) {
	list, err := c.dir.ListOAuthClients()
	if err != nil {
		log.Fatalf("hermex-admin: list-oauth-clients: %v", err)
	}
	if len(list) == 0 {
		outln("no built-in OAuth2 clients registered")
		return
	}
	outf("%-5s %-25s %-25s %-7s %s\n", "ID", "CLIENT-ID", "NAME", "PUBLIC", "ENABLED")
	for i := range list {
		cl := list[i]
		outf("%-5d %-25s %-25s %-7t %t\n", cl.ID, cl.ClientID, cl.Name, cl.IsPublic, cl.Enabled)
	}
}

func runCreateOAuthClient(c *cmdContext) {
	cl := directory.OAuthClient{
		ClientID: c.args[1],
		Name:     c.args[2],
		IsPublic: true,
		Enabled:  true,
	}
	for idx := range c.args[3:] {
		if err := applyOAuthClientFlag(c.args[3+idx], &cl); err != nil {
			log.Fatalf("hermex-admin: create-oauth-client: %v", err)
		}
	}
	id, err := c.dir.CreateOAuthClient(cl)
	if err != nil {
		log.Fatalf("hermex-admin: create-oauth-client: %v", err)
	}
	outf("OAuth2 client %q created with ID %d\n", cl.ClientID, id)
}

func runUpdateOAuthClient(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-oauth-client: at least one option is required")
	}
	id := parsePositiveID("update-oauth-client", c.args[1])
	cl, found, err := c.dir.GetOAuthClient(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-client: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-oauth-client: client %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := applyOAuthClientFlag(c.args[2+idx], &cl); err != nil {
			log.Fatalf("hermex-admin: update-oauth-client: %v", err)
		}
	}
	updated, err := c.dir.UpdateOAuthClient(cl)
	if err != nil {
		log.Fatalf("hermex-admin: update-oauth-client: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-oauth-client: client %d not found", id)
	}
	outf("OAuth2 client %d updated\n", id)
}

func runDeleteOAuthClient(c *cmdContext) {
	id := parsePositiveID("delete-oauth-client", c.args[1])
	deleted, err := c.dir.DeleteOAuthClient(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-oauth-client: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-oauth-client: client %d not found", id)
	}
	outf("OAuth2 client %d deleted\n", id)
}

func runListOAuthGrants(c *cmdContext) {
	list, err := c.dir.ListOAuthGrants(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: list-oauth-grants: %v", err)
	}
	if len(list) == 0 {
		outf("no active OAuth2 grants for %s\n", c.args[1])
		return
	}
	outf("%-5s %-25s %-25s %s\n", "ID", "CLIENT-ID", "CLIENT-NAME", "SCOPES")
	for i := range list {
		g := list[i]
		outf("%-5d %-25s %-25s %s\n", g.ID, g.ClientID, g.ClientName, g.Scopes)
	}
}

func runRevokeOAuthGrant(c *cmdContext) {
	id := parsePositiveID("revoke-oauth-grant", c.args[2])
	revoked, err := c.dir.RevokeOAuthGrantByID(c.args[1], id)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-oauth-grant: %v", err)
	}
	if !revoked {
		log.Fatalf("hermex-admin: revoke-oauth-grant: grant %d not found for %s", id, c.args[1])
	}
	outf("OAuth2 grant %d revoked for %s\n", id, c.args[1])
}
