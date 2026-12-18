package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/tlscert/dns01"
)

var acmeDNSCommands = []command{
	{
		name:    "list-acme-dns-providers",
		note:    "list configured ACME DNS-01 providers (credentials redacted)",
		minArgs: 0, maxArgs: 0,
		run: runListACMEDNSProviders,
	},
	{
		name:    "create-acme-dns-provider",
		args:    "<name> <provider> [options]...",
		note:    "create an ACME DNS-01 provider profile (--config-json, --creds-json, --patterns, --override-domain, --resolvers, --ttl, --default)",
		minArgs: 3, maxArgs: 0,
		run: runCreateACMEDNSProvider,
	},
	{
		name:    "update-acme-dns-provider",
		args:    "<id> [options]...",
		note:    "update an ACME DNS-01 provider profile",
		minArgs: 2, maxArgs: 0,
		run: runUpdateACMEDNSProvider,
	},
	{
		name:    "delete-acme-dns-provider",
		args:    "<id>",
		note:    "delete an ACME DNS-01 provider profile",
		minArgs: 2, maxArgs: 2,
		run: runDeleteACMEDNSProvider,
	},
	{
		name:    "test-acme-dns-provider",
		args:    "<id>",
		note:    "verify ACME DNS-01 provider connectivity and credentials",
		minArgs: 2, maxArgs: 2,
		run: runTestACMEDNSProvider,
	},
	{
		name:    "set-domain-acme-dns",
		args:    "<domain> [--provider-id=N|--clear-provider] [--wildcard=true|false|--clear-wildcard]",
		note:    "bind a domain to a DNS-01 provider profile and/or wildcard override",
		minArgs: 2, maxArgs: 4,
		run: runSetDomainACMEDNS,
	},
}

func init() {
	commands = append(commands, acmeDNSCommands...)
}

func redactCLIACMEProvider(p directory.ACMEDNSProvider) directory.ACMEDNSProvider {
	p.Credentials = nil
	return p
}

func writeACMECLIJSON(cmd string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	outln(string(raw))
}

func runListACMEDNSProviders(c *cmdContext) {
	rows, err := c.dir.ListACMEDNSProviders()
	if err != nil {
		log.Fatalf("hermex-admin: list-acme-dns-providers: %v", err)
	}
	out := make([]directory.ACMEDNSProvider, len(rows))
	for i := range rows {
		out[i] = redactCLIACMEProvider(rows[i])
	}
	writeACMECLIJSON("list-acme-dns-providers", out)
}

func parseACMEDNSFlags(args []string, dst *directory.ACMEDNSProvider, clearCreds *bool, hasEnabled *bool) error {
	fs := flag.NewFlagSet("acme-dns-provider", flag.ContinueOnError)
	patterns := fs.String("patterns", "", "comma-separated domain patterns")
	cfgJSON := fs.String("config-json", "", "JSON map of provider config")
	credsJSON := fs.String("creds-json", "", "JSON map of provider credentials")
	override := fs.String("override-domain", "", "CNAME challenge delegation override domain")
	resolvers := fs.String("resolvers", "", "comma-separated DNS resolvers")
	ttl := fs.Int("ttl", 0, "TXT TTL in seconds")
	delay := fs.Int("delay", 0, "propagation delay seconds")
	timeout := fs.Int("timeout", 0, "propagation timeout seconds")
	isDef := fs.Bool("default", false, "mark as default DNS-01 provider")
	enabled := fs.Bool("enabled", true, "enable provider")
	clearC := fs.Bool("clear-creds", false, "clear stored credentials")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return applyParsedACMEDNSFlags(fs, dst, acmeDNSFlagValues{
		patterns: *patterns, cfgJSON: *cfgJSON, credsJSON: *credsJSON,
		override: *override, resolvers: *resolvers,
		ttl: *ttl, delay: *delay, timeout: *timeout,
		isDef: *isDef, enabled: *enabled, clearC: *clearC,
	}, clearCreds, hasEnabled)
}

type acmeDNSFlagValues struct {
	patterns  string
	cfgJSON   string
	credsJSON string
	override  string
	resolvers string
	ttl       int
	delay     int
	timeout   int
	isDef     bool
	enabled   bool
	clearC    bool
}

func applyParsedACMEDNSFlags(fs *flag.FlagSet, dst *directory.ACMEDNSProvider, v acmeDNSFlagValues, clearCreds, hasEnabled *bool) error {
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	applyACMEDNSStringAndListFlags(dst, setFlags, v)
	applyACMEDNSNumericAndBoolFlags(dst, setFlags, v, clearCreds, hasEnabled)
	return decodeACMEDNSFlagMaps(dst, setFlags, v)
}

func applyACMEDNSStringAndListFlags(dst *directory.ACMEDNSProvider, setFlags map[string]bool, v acmeDNSFlagValues) {
	if setFlags["patterns"] {
		dst.DomainPatterns = splitTrimCSV(v.patterns)
	}
	if setFlags["override-domain"] {
		dst.OverrideDomain = strings.TrimSpace(v.override)
	}
	if setFlags["resolvers"] {
		dst.Resolvers = splitTrimCSV(v.resolvers)
	}
}

func applyACMEDNSNumericAndBoolFlags(dst *directory.ACMEDNSProvider, setFlags map[string]bool, v acmeDNSFlagValues, clearCreds, hasEnabled *bool) {
	if setFlags["ttl"] {
		dst.TTLSeconds = v.ttl
	}
	if setFlags["delay"] {
		dst.PropagationDelaySeconds = v.delay
	}
	if setFlags["timeout"] {
		dst.PropagationTimeoutSeconds = v.timeout
	}
	if setFlags["default"] {
		dst.IsDefault = v.isDef
	}
	if setFlags["enabled"] {
		dst.Enabled = v.enabled
		if hasEnabled != nil {
			*hasEnabled = true
		}
	}
	if setFlags["clear-creds"] && clearCreds != nil {
		*clearCreds = v.clearC
	}
}

func decodeACMEDNSFlagMaps(dst *directory.ACMEDNSProvider, setFlags map[string]bool, v acmeDNSFlagValues) error {
	if setFlags["config-json"] && strings.TrimSpace(v.cfgJSON) != "" {
		m := map[string]string{}
		if err := json.Unmarshal([]byte(v.cfgJSON), &m); err != nil {
			return fmt.Errorf("invalid --config-json: %w", err)
		}
		dst.Config = m
	}
	if setFlags["creds-json"] && strings.TrimSpace(v.credsJSON) != "" {
		m := map[string]string{}
		if err := json.Unmarshal([]byte(v.credsJSON), &m); err != nil {
			return fmt.Errorf("invalid --creds-json: %w", err)
		}
		dst.Credentials = m
	}
	return nil
}

func splitTrimCSV(raw string) []string {
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runCreateACMEDNSProvider(c *cmdContext) {
	p := directory.ACMEDNSProvider{
		Name:     strings.TrimSpace(c.args[1]),
		Provider: strings.ToLower(strings.TrimSpace(c.args[2])),
		Enabled:  true,
	}
	if err := parseACMEDNSFlags(c.args[3:], &p, nil, nil); err != nil {
		log.Fatalf("hermex-admin: create-acme-dns-provider: %v", err)
	}
	id, err := c.dir.CreateACMEDNSProvider(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-acme-dns-provider: %v", err)
	}
	created, _, err := c.dir.GetACMEDNSProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: create-acme-dns-provider: read back: %v", err)
	}
	writeACMECLIJSON("create-acme-dns-provider", redactCLIACMEProvider(created))
}

func runUpdateACMEDNSProvider(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-acme-dns-provider: invalid id %q", c.args[1])
	}
	cur, ok, err := c.dir.GetACMEDNSProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-acme-dns-provider: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: update-acme-dns-provider: provider %d not found", id)
	}
	cur.Credentials = nil
	var clearCreds, hasEnabled bool
	if err := parseACMEDNSFlags(c.args[2:], &cur, &clearCreds, &hasEnabled); err != nil {
		log.Fatalf("hermex-admin: update-acme-dns-provider: %v", err)
	}
	updOK, err := c.dir.UpdateACMEDNSProvider(cur, clearCreds)
	if err != nil {
		log.Fatalf("hermex-admin: update-acme-dns-provider: %v", err)
	}
	if !updOK {
		log.Fatalf("hermex-admin: update-acme-dns-provider: provider %d not found", id)
	}
	updated, _, gErr := c.dir.GetACMEDNSProvider(id)
	if gErr != nil {
		log.Fatalf("hermex-admin: update-acme-dns-provider: read back: %v", gErr)
	}
	writeACMECLIJSON("update-acme-dns-provider", redactCLIACMEProvider(updated))
}

func runDeleteACMEDNSProvider(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-acme-dns-provider: invalid id %q", c.args[1])
	}
	ok, err := c.dir.DeleteACMEDNSProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-acme-dns-provider: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-acme-dns-provider: provider %d not found", id)
	}
	outf("ACME DNS provider %d deleted\n", id)
}

func runTestACMEDNSProvider(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: test-acme-dns-provider: invalid id %q", c.args[1])
	}
	cfg, ok, err := c.dir.GetACMEDNSProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: test-acme-dns-provider: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: test-acme-dns-provider: provider %d not found", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	prov, bErr := dns01.Build(cfg)
	var testErr string
	passed := false
	if bErr != nil {
		testErr = bErr.Error()
	} else if vErr := prov.Verify(ctx); vErr != nil {
		testErr = vErr.Error()
	} else {
		passed = true
	}
	if err := c.dir.RecordACMEDNSProviderTest(id, passed, testErr); err != nil {
		log.Fatalf("hermex-admin: test-acme-dns-provider: record: %v", err)
	}
	writeACMECLIJSON("test-acme-dns-provider", map[string]any{"id": id, "ok": passed, "error": testErr})
}

func runSetDomainACMEDNS(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	dd, err := lookupDomainByName(c.dir, domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-acme-dns: %v", err)
	}
	provID, wild, err := parseDomainACMEDNSArgs(c.args[2:], dd.ACMEDNSProviderID, dd.ACMEWildcard)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-acme-dns: %v", err)
	}
	if _, err := c.dir.SetDomainACMEDNS(dd.ID, provID, wild); err != nil {
		log.Fatalf("hermex-admin: set-domain-acme-dns: %v", err)
	}
	updated, _, gErr := c.dir.GetDomain(dd.ID)
	if gErr != nil {
		log.Fatalf("hermex-admin: set-domain-acme-dns: read back: %v", gErr)
	}
	writeACMECLIJSON("set-domain-acme-dns", updated)
}

func lookupDomainByName(dir *directory.SQLDirectory, name string) (directory.DomainDetail, error) {
	list, err := dir.ListDomains()
	if err != nil {
		return directory.DomainDetail{}, err
	}
	for i := range list {
		if strings.EqualFold(list[i].Name, name) {
			dd, ok, gErr := dir.GetDomain(list[i].ID)
			if gErr != nil {
				return directory.DomainDetail{}, gErr
			}
			if !ok {
				return directory.DomainDetail{}, fmt.Errorf("domain %q not found", name)
			}
			return dd, nil
		}
	}
	return directory.DomainDetail{}, fmt.Errorf("domain %q not found", name)
}

func parseDomainACMEDNSArgs(args []string, curProv *int64, curWild *bool) (*int64, *bool, error) {
	provID, wild := curProv, curWild
	for _, a := range args {
		var err error
		provID, wild, err = applyDomainACMEDNSFlag(a, provID, wild)
		if err != nil {
			return nil, nil, err
		}
	}
	return provID, wild, nil
}

func applyDomainACMEDNSFlag(arg string, provID *int64, wild *bool) (*int64, *bool, error) {
	if rawID, ok := strings.CutPrefix(arg, "--provider-id="); ok {
		id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, fmt.Errorf("invalid --provider-id value in %q", arg)
		}
		return &id, wild, nil
	}
	if arg == "--clear-provider" {
		return nil, wild, nil
	}
	if arg == "--clear-wildcard" {
		return provID, nil, nil
	}
	if rawWild, ok := strings.CutPrefix(arg, "--wildcard="); ok {
		b, err := parseStrictBool(rawWild)
		if err != nil {
			return nil, nil, err
		}
		return provID, &b, nil
	}
	return nil, nil, fmt.Errorf("unknown flag %q", arg)
}

func parseStrictBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "on":
		return true, nil
	case "false", "0", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid --wildcard value %q", raw)
	}
}
