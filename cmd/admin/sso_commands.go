package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/sso"
)

var ssoCommands = []command{
	{
		name:    "list-sso-providers",
		note:    "list configured Web SSO (OIDC / OAuth2 / SAML 2.0) identity providers",
		minArgs: 0, maxArgs: 0,
		run: runListSSOProviders,
	},
	{
		name:    "create-sso-provider",
		args:    "[options]...",
		note:    "create Web SSO provider: --slug= --name= --type=oidc|oauth2|saml2 [endpoints/SAML/toggles]",
		minArgs: 1, maxArgs: 0,
		run: runCreateSSOProvider,
	},
	{
		name:    "update-sso-provider",
		args:    "<provider-id> [options]...",
		note:    "update Web SSO provider options",
		minArgs: 2, maxArgs: 0,
		run: runUpdateSSOProvider,
	},
	{
		name:    "delete-sso-provider",
		args:    "<provider-id>",
		note:    "delete a Web SSO provider and its domain bindings",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSSOProvider,
	},
	{
		name:    "import-sso-metadata",
		args:    "<provider-id> <source>",
		note:    "import SAML 2.0 IdP EntityID, SSO/SLO URLs, and certificates from --url=<url> or --file=<path>",
		minArgs: 3, maxArgs: 3,
		run: runImportSSOMetadata,
	},
	{
		name:    "rotate-sso-sp-key",
		args:    "<provider-id>",
		note:    "generate a new SAML 2.0 Service Provider certificate and private key",
		minArgs: 2, maxArgs: 2,
		run: runRotateSSOSPKey,
	},
	{
		name:    "list-sso-bindings",
		args:    "[domain]",
		note:    "list domain Web SSO bindings, optionally filtered by domain",
		minArgs: 1, maxArgs: 2,
		run: runListSSOBindings,
	},
	{
		name:    "bind-sso-domain",
		args:    "<provider-id> <domain> [options]...",
		note:    "bind a domain to a Web SSO provider (--enforce-sso=on|off --enabled=on|off)",
		minArgs: 3, maxArgs: 0,
		run: runBindSSODomain,
	},
	{
		name:    "update-sso-binding",
		args:    "<binding-id> [options]...",
		note:    "update a domain Web SSO binding (--provider-id= --enforce-sso=on|off --enabled=on|off)",
		minArgs: 2, maxArgs: 0,
		run: runUpdateSSOBinding,
	},
	{
		name:    "delete-sso-binding",
		args:    "<binding-id>",
		note:    "remove a domain Web SSO binding",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSSOBinding,
	},
}

func init() {
	commands = append(commands, ssoCommands...)
}

func applySSOProviderFlag(arg string, p *directory.SSOProvider) error {
	if handled, err := applySSOStringFlag(arg, p); handled || err != nil {
		return err
	}
	if handled, err := applySSOBoolFlag(arg, p); handled || err != nil {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applySSOStringFlag(arg string, p *directory.SSOProvider) (bool, error) {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--slug=", &p.Slug},
		{"--name=", &p.Name},
		{"--type=", &p.ProviderType},
		{"--issuer=", &p.Issuer},
		{"--auth-url=", &p.AuthorizationEndpoint},
		{"--token-url=", &p.TokenEndpoint},
		{"--userinfo-url=", &p.UserinfoEndpoint},
		{"--jwks-uri=", &p.JWKSURI},
		{"--end-session-url=", &p.EndSessionEndpoint},
		{"--client-id=", &p.ClientID},
		{"--client-secret=", &p.ClientSecret},
		{"--scopes=", &p.Scopes},
		{"--email-claim=", &p.EmailClaim},
		{"--idp-entity-id=", &p.SAMLIdPEntityID},
		{"--sso-url=", &p.SAMLSSOURL},
		{"--slo-url=", &p.SAMLSLOURL},
		{"--idp-certs-pem=", &p.SAMLIdPCertsPEM},
		{"--nameid-format=", &p.SAMLNameIDFormat},
		{"--email-attr=", &p.SAMLEmailAttribute},
		{"--metadata-url=", &p.SAMLMetadataURL},
	}
	for i := range fields {
		if val, ok := strings.CutPrefix(arg, fields[i].prefix); ok {
			*fields[i].target = val
			return true, nil
		}
	}
	return false, nil
}

func applySSOBoolFlag(arg string, p *directory.SSOProvider) (bool, error) {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &p.Enabled},
		{"--webmail=", &p.WebmailEnabled},
		{"--admin=", &p.AdminEnabled},
		{"--enforce-local-2fa=", &p.EnforceLocal2FA},
		{"--disable-password-login=", &p.DisablePasswordLogin},
		{"--sign-requests=", &p.SAMLSignRequests},
		{"--want-assertions-signed=", &p.SAMLWantAssertionsSigned},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*flags[i].target = *b
			return true, nil
		}
	}
	return false, nil
}

func runListSSOProviders(c *cmdContext) {
	list, err := c.dir.ListSSOProviders()
	if err != nil {
		log.Fatalf("hermex-admin: list-sso-providers: %v", err)
	}
	if len(list) == 0 {
		outln("no SSO providers configured")
		return
	}
	outf("%-5s %-18s %-22s %-7s %-7s %-6s %s\n", "ID", "SLUG", "NAME", "TYPE", "WEBMAIL", "ADMIN", "ENABLED")
	for i := range list {
		p := list[i]
		outf("%-5d %-18s %-22s %-7s %-7t %-6t %t\n", p.ID, p.Slug, p.Name, p.ProviderType, p.WebmailEnabled, p.AdminEnabled, p.Enabled)
	}
}

func ensureCLISAMLKeyPair(p *directory.SSOProvider) {
	if !strings.EqualFold(p.ProviderType, "saml2") || (p.SAMLSPCertPEM != "" && p.SAMLSPKeyPEM != "") {
		return
	}
	cert, key, err := sso.GenerateSAMLSPKeyPair("urn:hermex:sso:" + strings.TrimSpace(p.Slug))
	if err != nil {
		log.Fatalf("hermex-admin: generate SAML SP keypair: %v", err)
	}
	p.SAMLSPCertPEM = cert
	p.SAMLSPKeyPEM = key
}

func runCreateSSOProvider(c *cmdContext) {
	if len(c.args) < 2 {
		log.Fatal("hermex-admin: create-sso-provider: provider options are required")
	}
	p := directory.SSOProvider{
		ProviderType:             "oidc",
		Enabled:                  true,
		WebmailEnabled:           true,
		SAMLSignRequests:         true,
		SAMLWantAssertionsSigned: true,
	}
	for idx := range c.args[1:] {
		if err := applySSOProviderFlag(c.args[1+idx], &p); err != nil {
			log.Fatalf("hermex-admin: create-sso-provider: %v", err)
		}
	}
	ensureCLISAMLKeyPair(&p)
	id, err := c.dir.CreateSSOProvider(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-sso-provider: %v", err)
	}
	outf("SSO provider %q (%s) created with ID %d\n", p.Name, p.Slug, id)
}

func runUpdateSSOProvider(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-sso-provider: at least one option is required")
	}
	id := parsePositiveID("update-sso-provider", c.args[1])
	p, found, err := c.dir.GetSSOProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-sso-provider: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-sso-provider: provider %d not found", id)
	}
	for idx := range c.args[2:] {
		if err := applySSOProviderFlag(c.args[2+idx], &p); err != nil {
			log.Fatalf("hermex-admin: update-sso-provider: %v", err)
		}
	}
	ensureCLISAMLKeyPair(&p)
	updated, err := c.dir.UpdateSSOProvider(p)
	if err != nil || !updated {
		log.Fatalf("hermex-admin: update-sso-provider: updated=%t err=%v", updated, err)
	}
	outf("SSO provider %d updated\n", id)
}

func runDeleteSSOProvider(c *cmdContext) {
	id := parsePositiveID("delete-sso-provider", c.args[1])
	deleted, err := c.dir.DeleteSSOProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sso-provider: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sso-provider: provider %d not found", id)
	}
	outf("SSO provider %d deleted\n", id)
}

func runImportSSOMetadata(c *cmdContext) {
	id := parsePositiveID("import-sso-metadata", c.args[1])
	p, found, err := c.dir.GetSSOProvider(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: import-sso-metadata: provider %d not found (err=%v)", id, err)
	}
	if !strings.EqualFold(p.ProviderType, "saml2") {
		log.Fatalf("hermex-admin: import-sso-metadata: provider %d is %s, not saml2", id, p.ProviderType)
	}
	meta := loadCLISAMLMetadata(c.dir, c.args[2], &p)
	p.SAMLIdPEntityID = meta.EntityID
	p.SAMLSSOURL = meta.SSOURL
	p.SAMLSLOURL = meta.SLOURL
	p.SAMLIdPCertsPEM = meta.CertsPEM
	if _, err := c.dir.UpdateSSOProvider(p); err != nil {
		log.Fatalf("hermex-admin: import-sso-metadata: %v", err)
	}
	outf("imported SAML metadata for provider %d (EntityID=%s)\n", id, meta.EntityID)
}

func loadCLISAMLMetadata(dir *directory.SQLDirectory, flagArg string, p *directory.SSOProvider) sso.SAMLIdPMetadata {
	if metaURL, ok := strings.CutPrefix(flagArg, "--url="); ok {
		mgr := sso.NewManager(dir)
		meta, err := mgr.FetchSAMLIdPMetadata(context.Background(), metaURL)
		if err != nil {
			log.Fatalf("hermex-admin: import-sso-metadata: %v", err)
		}
		p.SAMLMetadataURL = metaURL
		return meta
	}
	if filePath, ok := strings.CutPrefix(flagArg, "--file="); ok {
		raw, err := os.ReadFile(filePath) // #nosec G304 -- operator-provided CLI metadata file path
		if err != nil {
			log.Fatalf("hermex-admin: import-sso-metadata: %v", err)
		}
		meta, err := sso.ParseSAMLIdPMetadata(raw)
		if err != nil {
			log.Fatalf("hermex-admin: import-sso-metadata: %v", err)
		}
		return meta
	}
	log.Fatalf("hermex-admin: import-sso-metadata: expected --url= or --file=, got %q", flagArg)
	return sso.SAMLIdPMetadata{}
}

func runRotateSSOSPKey(c *cmdContext) {
	id := parsePositiveID("rotate-sso-sp-key", c.args[1])
	p, found, err := c.dir.GetSSOProvider(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: rotate-sso-sp-key: provider %d not found (err=%v)", id, err)
	}
	if !strings.EqualFold(p.ProviderType, "saml2") {
		log.Fatalf("hermex-admin: rotate-sso-sp-key: provider %d is %s, not saml2", id, p.ProviderType)
	}
	cert, key, err := sso.GenerateSAMLSPKeyPair("urn:hermex:sso:" + p.Slug)
	if err != nil {
		log.Fatalf("hermex-admin: rotate-sso-sp-key: %v", err)
	}
	p.SAMLSPCertPEM = cert
	p.SAMLSPKeyPEM = key
	if _, err := c.dir.UpdateSSOProvider(p); err != nil {
		log.Fatalf("hermex-admin: rotate-sso-sp-key: %v", err)
	}
	outf("rotated SAML SP keypair for provider %d (%s)\n", id, p.Slug)
}

func runListSSOBindings(c *cmdContext) {
	domID := int64(0)
	if len(c.args) == 2 {
		id, found, err := c.dir.DomainID(c.args[1])
		if err != nil || !found {
			log.Fatalf("hermex-admin: list-sso-bindings: domain %q lookup failed (found=%t err=%v)", c.args[1], found, err)
		}
		domID = id
	}
	list, err := c.dir.ListSSODomainBindings(domID)
	if err != nil {
		log.Fatalf("hermex-admin: list-sso-bindings: %v", err)
	}
	if len(list) == 0 {
		outln("no SSO domain bindings configured")
		return
	}
	outf("%-5s %-25s %-20s %-11s %s\n", "ID", "DOMAIN", "PROVIDER", "ENFORCE-SSO", "ENABLED")
	for i := range list {
		b := list[i]
		outf("%-5d %-25s %-20s %-11t %t\n", b.ID, b.Domain, b.ProviderSlug, b.EnforceSSO, b.Enabled)
	}
}

func applySSOBindingFlag(arg string, b *directory.SSODomainBinding) error {
	if val, ok := strings.CutPrefix(arg, "--provider-id="); ok {
		b.ProviderID = parsePositiveID("sso-binding", val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--enforce-sso="); ok {
		flag, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		b.EnforceSSO = *flag
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--enabled="); ok {
		flag, err := parseOnOffFlag(val)
		if err != nil {
			return err
		}
		b.Enabled = *flag
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runBindSSODomain(c *cmdContext) {
	provID := parsePositiveID("bind-sso-domain", c.args[1])
	domID, found, err := c.dir.DomainID(c.args[2])
	if err != nil || !found {
		log.Fatalf("hermex-admin: bind-sso-domain: domain %q not found (err=%v)", c.args[2], err)
	}
	b := directory.SSODomainBinding{DomainID: domID, ProviderID: provID, Enabled: true}
	for idx := range c.args[3:] {
		if err := applySSOBindingFlag(c.args[3+idx], &b); err != nil {
			log.Fatalf("hermex-admin: bind-sso-domain: %v", err)
		}
	}
	id, err := c.dir.BindSSODomain(b)
	if err != nil {
		log.Fatalf("hermex-admin: bind-sso-domain: %v", err)
	}
	outf("domain %q bound to SSO provider %d (binding ID %d)\n", c.args[2], provID, id)
}

func runUpdateSSOBinding(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-sso-binding: at least one option is required")
	}
	id := parsePositiveID("update-sso-binding", c.args[1])
	b, found, err := c.dir.GetSSODomainBinding(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-sso-binding: binding %d not found (err=%v)", id, err)
	}
	for idx := range c.args[2:] {
		if err := applySSOBindingFlag(c.args[2+idx], &b); err != nil {
			log.Fatalf("hermex-admin: update-sso-binding: %v", err)
		}
	}
	if _, err := c.dir.UpdateSSODomainBinding(b); err != nil {
		log.Fatalf("hermex-admin: update-sso-binding: %v", err)
	}
	outf("SSO domain binding %d updated\n", id)
}

func runDeleteSSOBinding(c *cmdContext) {
	id := parsePositiveID("delete-sso-binding", c.args[1])
	deleted, err := c.dir.DeleteSSODomainBinding(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sso-binding: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sso-binding: binding %d not found", id)
	}
	outf("SSO domain binding %d deleted\n", id)
}
