package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/easpolicy"
)

var domainCommands = []command{
	{
		name:    "list-domains",
		note:    "list every domain with status and user limits",
		minArgs: 0, maxArgs: 0,
		run: runListDomains,
	},
	{
		name:    "show-domain",
		args:    "<domain>",
		note:    "show detailed configuration and features of a domain",
		minArgs: 2, maxArgs: 2,
		run: runShowDomain,
	},
	{
		name:    "update-domain",
		args:    "<domain> [options]...",
		note:    "update domain: --status, --max-users, --plus-addressing, --mta-sts, --org, --title, --address, --admin-name, --tel",
		minArgs: 2, maxArgs: 0,
		run: runUpdateDomain,
	},
	{
		name:    "delete-domain",
		args:    "<domain> [--purge]",
		note:    "delete domain from directory; --purge also removes on-disk mailboxes",
		minArgs: 2, maxArgs: 3,
		run: runDeleteDomain,
	},
	{
		name:    "set-catchall",
		args:    "<domain> [dest-email]",
		note:    "set or clear catchall recipient for unmatched addresses",
		minArgs: 2, maxArgs: 3,
		run: runSetCatchall,
	},
	{
		name:    "set-split-domain",
		args:    "<domain> [server]",
		note:    "set or clear split domain relay server for unhosted mailboxes",
		minArgs: 2, maxArgs: 3,
		run: runSetSplitDomain,
	},
	{
		name:    "set-domain-gateway",
		args:    "<domain> [host:port] [options]...",
		note:    "configure outbound SMTP gateway for domain; --delete to remove",
		minArgs: 2, maxArgs: 0,
		run: runSetDomainGateway,
	},
	{
		name:    "check-dns",
		args:    "<domain>",
		note:    "run live DNS diagnostics on MX, SPF, DKIM, DMARC and STS records",
		minArgs: 2, maxArgs: 2,
		run: runCheckDNS,
	},
	{
		name:    "set-domain-branding",
		args:    "<domain> [options]...",
		note:    "set webmail branding for domain: --name, --logo, --color, --footer",
		minArgs: 2, maxArgs: 0,
		run: runSetDomainBranding,
	},
	{
		name:    "set-domain-sendername",
		args:    "<domain> [internal-fmt] [external-fmt]",
		note:    "set internal and external sender name format templates",
		minArgs: 2, maxArgs: 4,
		run: runSetDomainSenderName,
	},
	{
		name:    "set-domain-defaults",
		args:    "<domain> [options]...",
		note:    "set new user defaults for domain: --quota, --lang, etc.",
		minArgs: 2, maxArgs: 0,
		run: runSetDomainDefaults,
	},
	{
		name:    "delete-domain-defaults",
		args:    "<domain>",
		note:    "remove per-domain creation defaults override so it inherits global",
		minArgs: 2, maxArgs: 2,
		run: runDeleteDomainDefaults,
	},
	{
		name:    "set-domain-syncpolicy",
		args:    "<domain> [policy-json]",
		note:    "get or set mobile device sync policy for domain",
		minArgs: 2, maxArgs: 3,
		run: runSetDomainSyncPolicy,
	},
	{
		name:    "set-domain-spam-threshold",
		args:    "<domain> [score|inherit]",
		note:    "get or set per-domain antispam kill threshold",
		minArgs: 2, maxArgs: 3,
		run: runSetDomainSpamThreshold,
	},
	{
		name:    "list-dkim",
		args:    "<domain>",
		note:    "list DKIM signing key selectors and active status for a domain",
		minArgs: 2, maxArgs: 2,
		run: runListDKIM,
	},
	{
		name:    "activate-dkim",
		args:    "<domain> <selector>",
		note:    "set the active DKIM signing key selector for a domain",
		minArgs: 3, maxArgs: 3,
		run: runActivateDKIM,
	},
	{
		name:    "delete-dkim",
		args:    "<domain> [selector]",
		note:    "delete all DKIM keys or a specific selector for a domain",
		minArgs: 2, maxArgs: 3,
		run: runDeleteDKIM,
	},
}

func init() {
	commands = append(commands, domainCommands...)
}

func domainStatusLabel(status int) string {
	if status == 0 {
		return "active"
	}
	return "suspended"
}

func runListDomains(c *cmdContext) {
	domains, err := c.dir.ListDomains()
	if err != nil {
		log.Fatalf("hermex-admin: list-domains: %v", err)
	}
	if len(domains) == 0 {
		outln("no domains found")
		return
	}
	outf("%-6s %-30s %-12s %-8s %-8s\n", "ID", "DOMAIN", "STATUS", "PLUS-ADDR", "MTA-STS")
	for idx := range domains {
		d := domains[idx]
		outf("%-6d %-30s %-12s %-8t %-8t\n", d.ID, d.Name, domainStatusLabel(d.Status), d.PlusAddressing, d.MTASTSEnabled)
	}
}

func resolveDomainID(dir *directory.SQLDirectory, name string) (int64, error) {
	id, err := strconv.ParseInt(name, 10, 64)
	if err == nil && id > 0 {
		return id, nil
	}
	domID, ok, err := dir.DomainID(name)
	if err != nil {
		return 0, err
	}
	if !ok || domID == 0 {
		return 0, fmt.Errorf("domain %q not found", name)
	}
	return domID, nil
}

func runShowDomain(c *cmdContext) {
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-domain: %v", err)
	}
	detail, ok, err := c.dir.GetDomain(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-domain: domain %d not found", id)
	}
	outf("ID:               %d\n", detail.ID)
	outf("Name:             %s\n", detail.Name)
	outf("Status:           %s\n", domainStatusLabel(detail.Status))
	outf("Users:            active=%d inactive=%d (max: %d)\n", detail.ActiveUsers, detail.InactiveUsers, detail.MaxUser)
	outf("Plus Addressing:  %t\n", detail.PlusAddressing)
	outf("MTA-STS Enabled:  %t\n", detail.MTASTSEnabled)
	showDomainExtended(c.dir, detail.Name, detail.ID)
}

func showDomainExtended(dir *directory.SQLDirectory, name string, domID int64) {
	showDomainRouting(dir, name)
	showDomainCustomization(dir, name, domID)
}

func showDomainRouting(dir *directory.SQLDirectory, name string) {
	if addr, ok, err := dir.GetDomainCatchAll(name); err == nil && ok {
		outf("Catch-all:        %s\n", addr)
	}
	if host, err := dir.SplitRelayHost(name); err == nil && host != "" {
		outf("Split Relay:      %s\n", host)
	}
	if gw, ok, err := dir.GetSMTPGateway(name); err == nil && ok {
		outf("Gateway:          %s:%d (%s)\n", gw.Host, gw.Port, gw.Encryption)
	}
	if in, out, err := dir.GetDomainAVScan(name); err == nil {
		outf("AV Scan:          inbound=%t outbound=%t\n", in, out)
	}
	if th, err := dir.GetDomainSpamThreshold(name); err == nil && th != nil {
		outf("Spam Threshold:   %d\n", *th)
	}
}

func showDomainCustomization(dir *directory.SQLDirectory, name string, domID int64) {
	if in, ex, err := dir.GetDomainNameTemplates(name); err == nil && (in != "" || ex != "") {
		outf("Sender Name Fmt:  internal=%q external=%q\n", in, ex)
	}
	if brand, ok, err := dir.GetDomainBranding(name); err == nil && ok {
		outf("Branding:         name=%q logo=%q color=%q\n", brand.AppName, brand.LogoURL, brand.PrimaryColor)
	}
	if cd, ok, err := dir.GetCreateDefaults(domID); err == nil && ok {
		lang, quota := "", int64(0)
		if cd.User.Lang != nil {
			lang = *cd.User.Lang
		}
		if cd.User.SendKB != nil {
			quota = *cd.User.SendKB
		}
		outf("Create Defaults:  quota=%d lang=%q\n", quota, lang)
	}
}

type domainUpdateOpts struct {
	status         *int
	maxUser        *int64
	plusAddressing *bool
	mtaSTS         *bool
	orgID          *int64
	title          *string
	address        *string
	adminName      *string
	tel            *string
}

func parseDomainUpdateFlag(arg string, opts *domainUpdateOpts) error {
	if handled, err := parseDomainUpdateTextFlag(arg, opts); handled || err != nil {
		return err
	}
	if handled, err := parseDomainUpdateNumFlag(arg, opts); handled || err != nil {
		return err
	}
	switch {
	case strings.HasPrefix(arg, "--status="):
		v := strings.TrimPrefix(arg, "--status=")
		st := 0
		if v == "suspended" {
			st = 1
		}
		opts.status = &st
	case strings.HasPrefix(arg, "--plus-addressing="):
		b := strings.TrimPrefix(arg, "--plus-addressing=") == "on"
		opts.plusAddressing = &b
	case strings.HasPrefix(arg, "--mta-sts="):
		b := strings.TrimPrefix(arg, "--mta-sts=") == "on"
		opts.mtaSTS = &b
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseDomainUpdateNumFlag(arg string, opts *domainUpdateOpts) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--max-users="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--max-users="), 10, 64)
		if err != nil {
			return true, fmt.Errorf("invalid max-users: %w", err)
		}
		opts.maxUser = &n
		return true, nil
	case strings.HasPrefix(arg, "--org="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--org="), 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid org id: %q", arg)
		}
		opts.orgID = &n
		return true, nil
	}
	return false, nil
}

func parseDomainUpdateTextFlag(arg string, opts *domainUpdateOpts) (bool, error) {
	fields := []struct {
		prefix string
		target **string
	}{
		{"--title=", &opts.title},
		{"--address=", &opts.address},
		{"--admin-name=", &opts.adminName},
		{"--tel=", &opts.tel},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = &val
			return true, nil
		}
	}
	return false, nil
}

func parseDomainUpdateArgs(args []string) (domainUpdateOpts, error) {
	opts := domainUpdateOpts{}
	for idx := range args {
		if err := parseDomainUpdateFlag(args[idx], &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyDomainUpdateOpts(upd *directory.DomainUpdate, opts domainUpdateOpts) {
	if opts.status != nil {
		upd.Status = *opts.status
	}
	if opts.maxUser != nil {
		upd.MaxUser = *opts.maxUser
	}
	if opts.plusAddressing != nil {
		upd.PlusAddressing = *opts.plusAddressing
	}
	if opts.mtaSTS != nil {
		upd.MTASTSEnabled = *opts.mtaSTS
	}
	if opts.title != nil {
		upd.Title = *opts.title
	}
	if opts.address != nil {
		upd.Address = *opts.address
	}
	if opts.adminName != nil {
		upd.AdminName = *opts.adminName
	}
	if opts.tel != nil {
		upd.Tel = *opts.tel
	}
}

func runUpdateDomain(c *cmdContext) {
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	cur, ok, err := c.dir.GetDomain(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-domain: domain not found: %v", err)
	}
	opts, err := parseDomainUpdateArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	upd := directory.DomainUpdate{
		Status:         cur.Status,
		MaxUser:        cur.MaxUser,
		Title:          cur.Title,
		Address:        cur.Address,
		AdminName:      cur.AdminName,
		Tel:            cur.Tel,
		PlusAddressing: cur.PlusAddressing,
		MTASTSEnabled:  cur.MTASTSEnabled,
	}
	applyDomainUpdateOpts(&upd, opts)
	if res, err := c.dir.UpdateDomain(id, upd); err != nil || !res {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	if opts.orgID != nil {
		if attached, err := c.dir.AssignDomainToOrg(id, *opts.orgID); err != nil || !attached {
			log.Fatalf("hermex-admin: update-domain org: %v", err)
		}
	}
	outf("domain %s (ID %d) updated\n", cur.Name, id)
}

func runDeleteDomain(c *cmdContext) {
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain: %v", err)
	}
	purge := false
	for idx := range c.args[2:] {
		if c.args[2:][idx] == "--purge" {
			purge = true
		}
	}
	res, err := c.dir.PurgeDomain(id, purge)
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-domain: domain %d not found", id)
	}
	outf("domain %d deleted (purge files: %t)\n", id, purge)
}

func runSetCatchall(c *cmdContext) {
	domain := c.args[1]
	dest := ""
	if len(c.args) > 2 {
		dest = c.args[2]
		if dest == "none" || dest == "off" {
			dest = ""
		}
	}
	if err := c.dir.SetDomainCatchAll(domain, dest); err != nil {
		log.Fatalf("hermex-admin: set-catchall: %v", err)
	}
	if dest == "" {
		outf("catchall disabled for domain %s\n", domain)
	} else {
		outf("catchall for domain %s set to %s\n", domain, dest)
	}
}

func runSetSplitDomain(c *cmdContext) {
	domain := c.args[1]
	host := ""
	if len(c.args) > 2 {
		host = c.args[2]
		if host == "none" || host == "off" {
			host = ""
		}
	}
	if err := c.dir.SetSplitRelayHost(domain, host); err != nil {
		log.Fatalf("hermex-admin: set-split-domain: %v", err)
	}
	if host == "" {
		outf("split domain disabled for domain %s\n", domain)
	} else {
		outf("split relay host for domain %s set to %s\n", domain, host)
	}
}

func parseGatewayFlags(args []string, gw *directory.SMTPGateway) bool {
	remove := false
	for idx := range args {
		a := args[idx]
		switch {
		case a == "--delete":
			remove = true
		case a == "--enable":
			gw.Enabled = true
		case a == "--disable":
			gw.Enabled = false
		case strings.HasPrefix(a, "--user="):
			gw.Username = strings.TrimPrefix(a, "--user=")
		case strings.HasPrefix(a, "--password="):
			gw.Password = strings.TrimPrefix(a, "--password=")
		case strings.HasPrefix(a, "--encryption="):
			gw.Encryption = strings.TrimPrefix(a, "--encryption=")
		}
	}
	return remove
}

func parseHostPort(addr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 587, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port in %q", addr)
	}
	return host, port, nil
}

func deleteDomainGateway(c *cmdContext, domain string) {
	if res, err := c.dir.DeleteSMTPGateway(domain); err != nil || !res {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	outf("gateway removed for domain %s\n", domain)
}

func runSetDomainGateway(c *cmdContext) {
	domain := c.args[1]
	if len(c.args) == 2 {
		deleteDomainGateway(c, domain)
		return
	}
	gw := directory.SMTPGateway{Enabled: true, Encryption: directory.GatewaySTARTTLS, Port: 587}
	if stored, found, sErr := c.dir.GetSMTPGateway(domain); sErr == nil && found {
		gw.Password = stored.Password
	}
	if parseGatewayFlags(c.args[2:], &gw) {
		deleteDomainGateway(c, domain)
		return
	}
	host, port, err := parseHostPort(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	gw.Host, gw.Port = host, port
	if err := c.dir.SetSMTPGateway(domain, gw); err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	outf("gateway for domain %s configured to %s:%d\n", domain, gw.Host, gw.Port)
}

func domainMTATSEnabled(dir *directory.SQLDirectory, domain string) bool {
	id, err := resolveDomainID(dir, domain)
	if err != nil {
		return false
	}
	det, ok, err := dir.GetDomain(id)
	if err != nil || !ok || !det.MTASTSEnabled {
		return false
	}
	sts, found, err := dir.GetMTASTSSettings()
	return err == nil && found && sts.Enabled
}

func runCheckDNS(c *cmdContext) {
	domain := c.args[1]
	keyInfo, ok, err := c.dir.GetDKIMKeyInfo(domain)
	selector := ""
	if err == nil && ok {
		selector = keyInfo.Selector
	}
	stsEnabled := domainMTATSEnabled(c.dir, domain)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := admin.CheckDomainDNS(ctx, net.DefaultResolver, domain, c.cfg.Hostname, selector, stsEnabled)
	outf("DNS check for %s:\n", domain)
	for idx := range rep.Items {
		item := rep.Items[idx]
		status := "[FAIL]"
		if item.OK {
			status = "[ OK ]"
		} else if item.Failed {
			status = "[WARN]"
		}
		outf("  %-6s %-25s %s\n", status, item.Label, item.Detail)
	}
}

func parseBrandingArgs(args []string) directory.DomainBranding {
	b := directory.DomainBranding{}
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--name="):
			b.AppName = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "--logo="):
			b.LogoURL = strings.TrimPrefix(a, "--logo=")
		case strings.HasPrefix(a, "--color="):
			b.PrimaryColor = strings.TrimPrefix(a, "--color=")
		case strings.HasPrefix(a, "--footer="):
			b.FooterText = strings.TrimPrefix(a, "--footer=")
		}
	}
	return b
}

func runSetDomainBranding(c *cmdContext) {
	domain := c.args[1]
	b := parseBrandingArgs(c.args[2:])
	if err := c.dir.SetDomainBranding(domain, b); err != nil {
		log.Fatalf("hermex-admin: set-domain-branding: %v", err)
	}
	outf("branding for domain %s updated\n", domain)
}

func runSetDomainSenderName(c *cmdContext) {
	domain := c.args[1]
	internalFmt, externalFmt := "", ""
	if len(c.args) > 2 {
		internalFmt = c.args[2]
	}
	if len(c.args) > 3 {
		externalFmt = c.args[3]
	}
	if err := c.dir.SetDomainNameTemplates(domain, internalFmt, externalFmt); err != nil {
		log.Fatalf("hermex-admin: set-domain-sendername: %v", err)
	}
	outf("sender name format for domain %s updated\n", domain)
}

func parseDefaultsArgs(args []string) directory.CreateDefaults {
	cd := directory.CreateDefaults{}
	for idx := range args {
		parseDomainDefaultArg(args[idx], &cd.User)
	}
	return cd
}

func parseDomainDefaultArg(arg string, u *directory.UserCreateDefaults) {
	if handled := parseDomainDefaultQuotaLang(arg, u); handled {
		return
	}
	if err := parseGlobalDefaultBoolFlag(arg, u); err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
}

func parseDomainDefaultQuotaLang(arg string, u *directory.UserCreateDefaults) bool {
	switch {
	case strings.HasPrefix(arg, "--quota="):
		if n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--quota="), 10, 64); err == nil {
			u.SendKB = &n
		}
	case strings.HasPrefix(arg, "--storage-mb="):
		if n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--storage-mb="), 10, 64); err == nil {
			kb := n * 1024
			u.StorageKB = &kb
		}
	case strings.HasPrefix(arg, "--receive-mb="):
		if n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--receive-mb="), 10, 64); err == nil {
			kb := n * 1024
			u.ReceiveKB = &kb
		}
	case strings.HasPrefix(arg, "--send-mb="):
		if n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--send-mb="), 10, 64); err == nil {
			kb := n * 1024
			u.SendKB = &kb
		}
	case strings.HasPrefix(arg, "--lang="):
		l := strings.TrimPrefix(arg, "--lang=")
		u.Lang = &l
	default:
		return false
	}
	return true
}

func runSetDomainDefaults(c *cmdContext) {
	domain := c.args[1]
	domID, err := resolveDomainID(c.dir, domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	cd := parseDefaultsArgs(c.args[2:])
	if err := c.dir.SetCreateDefaults(domID, cd); err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	outf("creation defaults for domain %s updated\n", domain)
}

func runSetDomainSyncPolicy(c *cmdContext) {
	domain := c.args[1]
	if len(c.args) < 3 {
		pol, err := c.dir.GetDomainSyncPolicy(domain)
		if err != nil {
			log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
		}
		raw, err := json.MarshalIndent(pol, "", "  ")
		if err != nil {
			log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
		}
		outln(string(raw))
		return
	}
	var p easpolicy.Policy
	if err := json.Unmarshal([]byte(c.args[2]), &p); err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: invalid JSON: %v", err)
	}
	if err := p.Validate(); err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: invalid policy: %v", err)
	}
	if res, err := c.dir.SetDomainSyncPolicy(domain, p); err != nil || !res {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	outf("sync policy for domain %s updated\n", domain)
}

func runDeleteDomainDefaults(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain-defaults: %v", err)
	}
	deleted, err := c.dir.DeleteCreateDefaults(domID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain-defaults: %v", err)
	}
	outf("domain defaults for %s cleared (existed=%t)\n", c.args[1], deleted)
}

func runListDKIM(c *cmdContext) {
	keys, err := c.dir.ListDKIMKeys(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: list-dkim: %v", err)
	}
	if len(keys) == 0 {
		outln("no DKIM keys found")
		return
	}
	outf("%-20s %-8s %-8s %s\n", "SELECTOR", "ACTIVE", "ENABLED", "DNS-TXT")
	for idx := range keys {
		k := keys[idx]
		outf("%-20s %-8t %-8t %s\n", k.Selector, k.Active, k.Enabled, k.PublicTXT)
	}
}

func runSetDomainSpamThreshold(c *cmdContext) {
	domain := c.args[1]
	if len(c.args) < 3 {
		th, err := c.dir.GetDomainSpamThreshold(domain)
		if err != nil {
			log.Fatalf("hermex-admin: set-domain-spam-threshold: %v", err)
		}
		if th == nil {
			outf("spam threshold for domain %s: inherit\n", domain)
			return
		}
		outf("spam threshold for domain %s: %d\n", domain, *th)
		return
	}
	th, err := parseSpamThresholdArg(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-spam-threshold: %v", err)
	}
	if err := c.dir.SetDomainSpamThreshold(domain, th); err != nil {
		log.Fatalf("hermex-admin: set-domain-spam-threshold: %v", err)
	}
	if th == nil {
		outf("spam threshold for domain %s reset to inherit\n", domain)
		return
	}
	outf("spam threshold for domain %s set to %d\n", domain, *th)
}

func runActivateDKIM(c *cmdContext) {
	domain, selector := c.args[1], c.args[2]
	if err := c.dir.SetActiveDKIMKey(domain, selector); err != nil {
		log.Fatalf("hermex-admin: activate-dkim: %v", err)
	}
	outf("active DKIM selector for %s set to %s\n", domain, selector)
}

func runDeleteDKIM(c *cmdContext) {
	domain := c.args[1]
	if len(c.args) == 3 {
		selector := c.args[2]
		if err := c.dir.DeleteDKIMKeySelector(domain, selector); err != nil {
			log.Fatalf("hermex-admin: delete-dkim: %v", err)
		}
		outf("DKIM selector %s deleted for %s\n", selector, domain)
		return
	}
	if err := c.dir.DeleteDKIMKey(domain); err != nil {
		log.Fatalf("hermex-admin: delete-dkim: %v", err)
	}
	outf("all DKIM keys deleted for %s\n", domain)
}
