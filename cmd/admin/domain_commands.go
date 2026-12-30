package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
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
		note:    "update domain: --status, --homeserver, --max-users, --plus-addressing, --mta-sts, --wkd, --autocrypt, --hkp, --dane, --ldap-srv, --mobileconfig, --sieve-rule-mode, --org, --title, --address, --admin-name, --tel",
		minArgs: 2, maxArgs: 0,
		run: runUpdateDomain,
	},
	{
		name:    "set-domain-homeserver",
		args:    "<domain> <node-id>",
		note:    "assign default backend server node ID (0-255) for a domain",
		minArgs: 3, maxArgs: 3,
		run: runSetDomainHomeserver,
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
		note:    "get, set, or remove (--delete) outbound SMTP gateway for domain",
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
		note:    "get or set webmail branding for domain: --name, --logo, --color, --footer",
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
		note:    "get or set new user defaults for domain: --quota, --lang, etc.",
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
		note:    "get, set, or clear ('none') mobile device sync policy for domain",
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
		name:    "show-dkim-mode",
		args:    "<domain>",
		note:    "show DKIM signing mode (single or dual) and active selectors for a domain",
		minArgs: 2, maxArgs: 2,
		run: runShowDKIMMode,
	},
	{
		name:    "set-dkim-mode",
		args:    "<domain> <single|dual>",
		note:    "set DKIM signing mode to single or dual (concurrent RSA + Ed25519)",
		minArgs: 3, maxArgs: 3,
		run: runSetDKIMMode,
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
	{
		name:    "list-canned-responses",
		args:    "<domain>",
		note:    "list canned response templates configured for a domain",
		minArgs: 2, maxArgs: 2,
		run: runListCannedResponses,
	},
	{
		name:    "create-canned-response",
		args:    "<domain> [options]...",
		note:    "create a canned response template (--name=, --body=, --category=, --shortcut=, --subject=, --html, --scope=domain|team|personal, --owner=, --to=, --cc=, --bcc=, --workspaces=)",
		minArgs: 2, maxArgs: 0,
		run: runCreateCannedResponse,
	},
	{
		name:    "update-canned-response",
		args:    "<domain> <id> [options]...",
		note:    "update a canned response template (--name=, --category=, --shortcut=, --subject=, --body=, --html=true|false, --scope=, --owner=, --to=, --cc=, --bcc=, --workspaces=)",
		minArgs: 3, maxArgs: 0,
		run: runUpdateCannedResponse,
	},
	{
		name:    "delete-canned-response",
		args:    "<domain> <id>",
		note:    "delete a canned response template by id",
		minArgs: 3, maxArgs: 3,
		run: runDeleteCannedResponse,
	},
	{
		name:    "list-canned-attachments",
		args:    "<domain> <id>",
		note:    "list reusable attachments stored on a canned response template",
		minArgs: 3, maxArgs: 3,
		run: runListCannedAttachments,
	},
	{
		name:    "add-canned-attachment",
		args:    "<domain> <id> --file=<path> [--name=<filename>]",
		note:    "upload a reusable file attachment to a canned response template",
		minArgs: 4, maxArgs: 5,
		run: runAddCannedAttachment,
	},
	{
		name:    "delete-canned-attachment",
		args:    "<domain> <id> <attID>",
		note:    "delete a reusable file attachment from a canned response template",
		minArgs: 4, maxArgs: 4,
		run: runDeleteCannedAttachment,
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
	outf("%-6s %-30s %-12s %-5s %-8s %-8s %-8s\n", "ID", "DOMAIN", "STATUS", "NODE", "PLUS-ADDR", "MTA-STS", "WKD")
	for idx := range domains {
		d := domains[idx]
		outf("%-6d %-30s %-12s %-5d %-8t %-8t %-8t\n", d.ID, d.Name, domainStatusLabel(d.Status), d.Homeserver, d.PlusAddressing, d.MTASTSEnabled, d.WKDEnabled)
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
	outf("Homeserver:       %d\n", detail.Homeserver)
	outf("Users:            active=%d inactive=%d virtual=%d (max: %d)\n", detail.ActiveUsers, detail.InactiveUsers, detail.VirtualUsers, detail.MaxUser)
	outf("Plus Addressing:  %t\n", detail.PlusAddressing)
	outf("MTA-STS Enabled:  %t\n", detail.MTASTSEnabled)
	outf("WKD Enabled:      %t\n", detail.WKDEnabled)
	outf("Autocrypt:        %t\n", detail.AutocryptEnabled)
	outf("HKP Enabled:      %t\n", detail.HKPEnabled)
	outf("DANE Enabled:     %t\n", detail.DANEEnabled)
	outf("LDAP SRV:         %t\n", detail.LDAPSRVEnabled)
	outf("MobileConfig:     %t\n", detail.MobileConfigEnabled)
	outf("Sieve Rule Mode:  %s\n", domainSieveRuleLabel(detail.SieveRuleMode))
	showDomainMeta(detail)
	showDomainExtended(c.dir, detail.Name, detail.ID)
}

func showDomainMeta(detail directory.DomainDetail) {
	if detail.OrgID > 0 {
		outf("Org ID:           %d\n", detail.OrgID)
	}
	if detail.Title != "" {
		outf("Title:            %s\n", detail.Title)
	}
	if detail.Address != "" {
		outf("Address:          %s\n", detail.Address)
	}
	if detail.AdminName != "" {
		outf("Admin Name:       %s\n", detail.AdminName)
	}
	if detail.Tel != "" {
		outf("Tel:              %s\n", detail.Tel)
	}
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
		outf("Gateway:          %s:%d (%s, enabled=%t)\n", gw.Host, gw.Port, gw.Encryption, gw.Enabled)
	}
	showDomainSecurityRouting(dir, name)
}

func showDomainSecurityRouting(dir *directory.SQLDirectory, name string) {
	if in, out, err := dir.GetDomainAVScan(name); err == nil {
		outf("AV Scan:          inbound=%t outbound=%t\n", in, out)
	}
	if th, err := dir.GetDomainSpamThreshold(name); err == nil && th != nil {
		outf("Spam Threshold:   %d\n", *th)
	}
	if dkim, ok, err := dir.GetDKIMKeyInfo(name); err == nil && ok {
		outf("DKIM:             selector=%s enabled=%t active=%t\n", dkim.Selector, dkim.Enabled, dkim.Active)
	}
	if poolName, ips, err := dir.ResolveDomainEgressIPs(name); err == nil && poolName != "" {
		outf("Egress Pool:      %s (%d active IPs)\n", poolName, len(ips))
	}
}

func showDomainCustomization(dir *directory.SQLDirectory, name string, domID int64) {
	if in, ex, err := dir.GetDomainNameTemplates(name); err == nil && (in != "" || ex != "") {
		outf("Sender Name Fmt:  internal=%q external=%q\n", in, ex)
	}
	if brand, ok, err := dir.GetDomainBranding(name); err == nil && ok {
		outf("Branding:         name=%q logo=%q color=%q footer=%q\n", brand.AppName, brand.LogoURL, brand.PrimaryColor, brand.FooterText)
	}
	if cd, ok, err := dir.GetCreateDefaults(domID); err == nil && ok {
		showDomainDefaults(cd.User)
	}
}

func showDomainDefaults(u directory.UserCreateDefaults) {
	parts := domainDefaultParts(u)
	if len(parts) > 0 {
		outf("Create Defaults:  %s\n", strings.Join(parts, " "))
	}
}

func domainDefaultParts(u directory.UserCreateDefaults) []string {
	var parts []string
	if u.StorageKB != nil {
		parts = append(parts, fmt.Sprintf("storage_kb=%d", *u.StorageKB))
	}
	if u.ReceiveKB != nil {
		parts = append(parts, fmt.Sprintf("receive_kb=%d", *u.ReceiveKB))
	}
	if u.SendKB != nil {
		parts = append(parts, fmt.Sprintf("send_kb=%d", *u.SendKB))
	}
	if u.Lang != nil {
		parts = append(parts, fmt.Sprintf("lang=%q", *u.Lang))
	}
	for _, bf := range []struct {
		name string
		val  *bool
	}{
		{"web", u.Web}, {"eas", u.EAS}, {"dav", u.DAV},
		{"sieve", u.Sieve}, {"jmap", u.JMAP},
		{"smtp", u.SMTP}, {"pop3_imap", u.POP3IMAP}, {"chgpasswd", u.ChgPasswd},
	} {
		if bf.val != nil {
			parts = append(parts, fmt.Sprintf("%s=%t", bf.name, *bf.val))
		}
	}
	return parts
}

type domainUpdateOpts struct {
	status               *int
	homeserver           *int
	maxUser              *int64
	plusAddressing       *bool
	mtaSTS               *bool
	wkd                  *bool
	autocrypt            *bool
	hkp                  *bool
	dane                 *bool
	ldapSRV              *bool
	mobileconfig         *bool
	orgID                *int64
	title                *string
	address              *string
	adminName            *string
	tel                  *string
	sieveRuleMode        *string
	defaultRelayPriority *int
	clearRelayPriority   bool
}

func domainSieveRuleLabel(mode string) string {
	if strings.TrimSpace(mode) == "" {
		return "inherit"
	}
	return mode
}

func parseDomainStatus(val string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "active":
		return 0, nil
	case "suspended":
		return 1, nil
	default:
		return 0, fmt.Errorf("invalid status %q (must be active or suspended)", val)
	}
}

func parseDomainUpdateFlag(arg string, opts *domainUpdateOpts) error {
	if handled, err := parseDomainUpdateTextFlag(arg, opts); handled || err != nil {
		return err
	}
	if handled, err := parseDomainUpdateNumFlag(arg, opts); handled || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--status="); ok {
		st, err := parseDomainStatus(val)
		if err != nil {
			return err
		}
		opts.status = &st
		return nil
	}
	return parseDomainUpdateBoolFlag(arg, opts)
}

func parseDomainUpdateBoolFlag(arg string, opts *domainUpdateOpts) error {
	for _, bf := range []struct {
		prefix string
		target **bool
	}{
		{"--plus-addressing=", &opts.plusAddressing},
		{"--mta-sts=", &opts.mtaSTS},
		{"--wkd=", &opts.wkd},
		{"--autocrypt=", &opts.autocrypt},
		{"--hkp=", &opts.hkp},
		{"--dane=", &opts.dane},
		{"--ldap-srv=", &opts.ldapSRV},
		{"--mobileconfig=", &opts.mobileconfig},
	} {
		if val, ok := strings.CutPrefix(arg, bf.prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*bf.target = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseDomainUpdateNumFlag(arg string, opts *domainUpdateOpts) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--homeserver="):
		n, err := parseServerNodeID(strings.TrimPrefix(arg, "--homeserver="))
		if err != nil {
			return true, err
		}
		opts.homeserver = &n
		return true, nil
	case strings.HasPrefix(arg, "--max-users="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--max-users="), 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid max-users %q", arg)
		}
		opts.maxUser = &n
		return true, nil
	case strings.HasPrefix(arg, "--org="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--org="), 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid org id %q", arg)
		}
		opts.orgID = &n
		return true, nil
	case strings.HasPrefix(arg, "--default-relay-priority="):
		return parseDomainRelayPriorityFlag(strings.TrimPrefix(arg, "--default-relay-priority="), opts)
	}
	return false, nil
}

func parseDomainRelayPriorityFlag(raw string, opts *domainUpdateOpts) (bool, error) {
	val := strings.ToLower(strings.TrimSpace(raw))
	if val == "" || val == "inherit" || val == "none" {
		opts.clearRelayPriority = true
		opts.defaultRelayPriority = nil
		return true, nil
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < -9 || n > 9 {
		return true, fmt.Errorf("invalid default-relay-priority %q (must be -9..9 or inherit)", raw)
	}
	opts.clearRelayPriority = false
	opts.defaultRelayPriority = &n
	return true, nil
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
	if val, ok := strings.CutPrefix(arg, "--sieve-rule-mode="); ok {
		mode := strings.TrimSpace(val)
		if mode == "inherit" {
			mode = ""
		}
		if !directory.ValidDomainSieveRuleMode(mode) {
			return true, fmt.Errorf("invalid sieve-rule-mode %q", val)
		}
		opts.sieveRuleMode = &mode
		return true, nil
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
	if opts.homeserver != nil {
		upd.Homeserver = *opts.homeserver
	}
	if opts.maxUser != nil {
		upd.MaxUser = *opts.maxUser
	}
	applyDomainBoolOpts(upd, opts)
	applyDomainTextOpts(upd, opts)
}

func applyDomainBoolOpts(upd *directory.DomainUpdate, opts domainUpdateOpts) {
	if opts.plusAddressing != nil {
		upd.PlusAddressing = *opts.plusAddressing
	}
	if opts.mtaSTS != nil {
		upd.MTASTSEnabled = *opts.mtaSTS
	}
	if opts.wkd != nil {
		upd.WKDEnabled = *opts.wkd
	}
	if opts.autocrypt != nil {
		upd.AutocryptEnabled = *opts.autocrypt
	}
	if opts.hkp != nil {
		upd.HKPEnabled = *opts.hkp
	}
	if opts.dane != nil {
		upd.DANEEnabled = *opts.dane
	}
	if opts.ldapSRV != nil {
		upd.LDAPSRVEnabled = opts.ldapSRV
	}
	if opts.mobileconfig != nil {
		upd.MobileConfigEnabled = opts.mobileconfig
	}
}

func applyDomainTextOpts(upd *directory.DomainUpdate, opts domainUpdateOpts) {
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
	if opts.sieveRuleMode != nil {
		upd.SieveRuleMode = *opts.sieveRuleMode
	}
	if opts.clearRelayPriority {
		upd.DefaultRelayPriority = nil
	} else if opts.defaultRelayPriority != nil {
		upd.DefaultRelayPriority = opts.defaultRelayPriority
	}
}

func runUpdateDomain(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-domain: at least one option is required")
	}
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	cur, ok, err := c.dir.GetDomain(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: update-domain: domain %q not found", c.args[1])
	}
	opts, err := parseDomainUpdateArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	upd := directory.DomainUpdate{
		Status:               cur.Status,
		Homeserver:           cur.Homeserver,
		MaxUser:              cur.MaxUser,
		Title:                cur.Title,
		Address:              cur.Address,
		AdminName:            cur.AdminName,
		Tel:                  cur.Tel,
		PlusAddressing:       cur.PlusAddressing,
		MTASTSEnabled:        cur.MTASTSEnabled,
		WKDEnabled:           cur.WKDEnabled,
		AutocryptEnabled:     cur.AutocryptEnabled,
		HKPEnabled:           cur.HKPEnabled,
		DANEEnabled:          cur.DANEEnabled,
		SieveRuleMode:        cur.SieveRuleMode,
		DefaultRelayPriority: cur.DefaultRelayPriority,
	}
	applyDomainUpdateOpts(&upd, opts)
	res, err := c.dir.UpdateDomain(id, upd)
	if err != nil {
		log.Fatalf("hermex-admin: update-domain: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: update-domain: domain %d not found", id)
	}
	assignDomainOrgIfSet(c.dir, id, opts.orgID)
	outf("domain %s (ID %d) updated\n", cur.Name, id)
}

func runSetDomainHomeserver(c *cmdContext) {
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-homeserver: %v", err)
	}
	nodeID, err := parseServerNodeID(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-homeserver: %v", err)
	}
	cur, ok, err := c.dir.GetDomain(id)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-homeserver: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-domain-homeserver: domain %q not found", c.args[1])
	}
	upd := directory.DomainUpdate{
		Status: cur.Status, Homeserver: nodeID, MaxUser: cur.MaxUser,
		Title: cur.Title, Address: cur.Address, AdminName: cur.AdminName, Tel: cur.Tel,
		PlusAddressing: cur.PlusAddressing, MTASTSEnabled: cur.MTASTSEnabled,
		WKDEnabled: cur.WKDEnabled, DANEEnabled: cur.DANEEnabled, SieveRuleMode: cur.SieveRuleMode,
		DefaultRelayPriority: cur.DefaultRelayPriority,
	}
	if updated, uErr := c.dir.UpdateDomain(id, upd); uErr != nil || !updated {
		log.Fatalf("hermex-admin: set-domain-homeserver: updated=%v err=%v", updated, uErr)
	}
	outf("domain %s homeserver set to %d\n", cur.Name, nodeID)
}

func assignDomainOrgIfSet(dir *directory.SQLDirectory, id int64, orgID *int64) {
	if orgID == nil {
		return
	}
	attached, err := dir.AssignDomainToOrg(id, *orgID)
	if err != nil {
		log.Fatalf("hermex-admin: update-domain org: %v", err)
	}
	if !attached {
		log.Fatalf("hermex-admin: update-domain org: domain %d not found", id)
	}
}

func runDeleteDomain(c *cmdContext) {
	id, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain: %v", err)
	}
	purge := false
	for idx := range c.args[2:] {
		arg := c.args[2+idx]
		if arg != "--purge" {
			log.Fatalf("hermex-admin: delete-domain: unknown option %q", arg)
		}
		purge = true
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

func parseGatewayOptions(args []string, gw *directory.SMTPGateway) (bool, error) {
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
		default:
			return false, fmt.Errorf("unknown option %q", a)
		}
	}
	return remove, nil
}

func parseHostPort(addr string) (string, int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.HasPrefix(addr, "-") {
		return "", 0, fmt.Errorf("invalid host %q", addr)
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
			return "", 0, fmt.Errorf("invalid host:port %q", addr)
		}
		return addr, 587, nil
	}
	return validateSplitHostPort(host, portStr, addr)
}

func validateSplitHostPort(host, portStr, raw string) (string, int, error) {
	if strings.TrimSpace(host) == "" || strings.HasPrefix(host, "-") {
		return "", 0, fmt.Errorf("invalid host in %q", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port in %q", raw)
	}
	return host, port, nil
}

func deleteDomainGateway(c *cmdContext, domain string) {
	res, err := c.dir.DeleteSMTPGateway(domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: set-domain-gateway: no gateway configured for domain %s", domain)
	}
	outf("gateway removed for domain %s\n", domain)
}

func printGatewaySummary(label string, gw directory.SMTPGateway, found bool) {
	if !found {
		outf("no gateway configured for %s\n", label)
		return
	}
	passState := "unset"
	if gw.Password != "" {
		passState = "set"
	}
	outf("gateway for %s: host=%s:%d enabled=%t encryption=%s user=%q password=%s\n",
		label, gw.Host, gw.Port, gw.Enabled, gw.Encryption, gw.Username, passState)
}

func runSetDomainGateway(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	stored, found, sErr := c.dir.GetSMTPGateway(domain)
	if sErr != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", sErr)
	}
	if len(c.args) == 2 {
		printGatewaySummary("domain "+domain, stored, found)
		return
	}
	arg2 := c.args[2]
	if arg2 == "off" || arg2 == "none" {
		if len(c.args) > 3 {
			log.Fatalf("hermex-admin: set-domain-gateway: unexpected option %q after %s", c.args[3], arg2)
		}
		deleteDomainGateway(c, domain)
		return
	}
	gw, remove, err := applyGatewayUpdateArgs(stored, found, c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	if remove {
		deleteDomainGateway(c, domain)
		return
	}
	if err := c.dir.SetSMTPGateway(domain, gw); err != nil {
		log.Fatalf("hermex-admin: set-domain-gateway: %v", err)
	}
	outf("gateway for domain %s configured to %s:%d (enabled=%t)\n", domain, gw.Host, gw.Port, gw.Enabled)
}

func applyGatewayUpdateArgs(stored directory.SMTPGateway, found bool, args []string) (directory.SMTPGateway, bool, error) {
	gw := directory.SMTPGateway{Enabled: true, Encryption: directory.GatewaySTARTTLS, Port: 587}
	if found {
		gw = stored
	}
	if strings.HasPrefix(args[0], "--") {
		remove, err := parseGatewayOptions(args, &gw)
		if err != nil {
			return gw, false, err
		}
		if remove {
			return gw, true, nil
		}
		if !found {
			return gw, false, fmt.Errorf("host:port is required when configuring a new gateway")
		}
		return gw, false, nil
	}
	host, port, err := parseHostPort(args[0])
	if err != nil {
		return gw, false, err
	}
	gw.Host, gw.Port = host, port
	remove, err := parseGatewayOptions(args[1:], &gw)
	return gw, remove, err
}

func domainDNSCheckFlags(dir *directory.SQLDirectory, domain string) (stsOn, wkdOn, hkpOn, daneOn, ldapSRVOn bool) {
	id, err := resolveDomainID(dir, domain)
	if err != nil {
		return false, false, false, false, false
	}
	det, ok, err := dir.GetDomain(id)
	if err != nil || !ok {
		return false, false, false, false, false
	}
	wkdOn = det.WKDEnabled
	hkpOn = det.HKPEnabled
	daneOn = det.DANEEnabled
	ldapSRVOn = det.LDAPSRVEnabled
	if det.MTASTSEnabled {
		sts, found, err := dir.GetMTASTSSettings()
		stsOn = err == nil && found && sts.Enabled
	}
	return stsOn, wkdOn, hkpOn, daneOn, ldapSRVOn
}

func resolveCheckDNSFlagsAndEgress(dir *directory.SQLDirectory, domain string, alias *directory.DomainAlias) (bool, bool, bool, bool, bool, string) {
	if alias == nil {
		stsEnabled, wkdEnabled, hkpEnabled, daneEnabled, ldapSRVEnabled := domainDNSCheckFlags(dir, domain)
		return stsEnabled, wkdEnabled, hkpEnabled, daneEnabled, ldapSRVEnabled, domain
	}
	sts, found, sErr := dir.GetMTASTSSettings()
	stsEnabled := alias.MTASTSEnabled && sErr == nil && found && sts.Enabled
	return stsEnabled, alias.WKDEnabled, false, alias.DANEEnabled, false, alias.TargetDomain
}

func runCheckDNS(c *cmdContext) {
	domain := c.args[1]
	alias, err := requireDomainOrAlias(c.dir, domain)
	if err != nil {
		log.Fatalf("hermex-admin: check-dns: %v", err)
	}
	keyInfo, ok, err := c.dir.GetDKIMKeyInfo(domain)
	selector := ""
	if err == nil && ok {
		selector = keyInfo.Selector
	}
	stsEnabled, wkdEnabled, hkpEnabled, daneEnabled, ldapSRVEnabled, egressDom := resolveCheckDNSFlagsAndEgress(c.dir, domain, alias)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	httpsRec, hasHTTPS := admin.ComputeServerHTTPSRecord(c.dir, c.cfg.Hostname)
	opts := admin.DomainCheckOptions{
		MTASTSEnabled:       stsEnabled,
		WKDEnabled:          wkdEnabled,
		HKPEnabled:          hkpEnabled,
		DANEEnabled:         daneEnabled,
		LDAPSRVEnabled:      ldapSRVEnabled,
		ExpectedTLSA:        admin.ComputeServerTLSA(c.dir, c.cfg.Hostname, c.cfg.TLSCert),
		EgressIPs:           resolveCLIDomainEgressIPs(c.dir, egressDom),
		ACMEChallengeTarget: resolveCLIACMEChallengeTarget(c.dir, domain),
		ExtraDKIMKeys:       resolveCLIDKIMKeys(c.dir, domain),
		WildcardSubdomainMX: resolveCLIWildcardSubdomainMX(c.dir, domain),
		HTTPSRecordEnabled:  hasHTTPS,
		ExpectedHTTPS:       httpsRec,
	}
	rep := admin.CheckDomainDNSWithOptions(ctx, net.DefaultResolver, domain, c.cfg.Hostname, selector, opts)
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

func parseBrandingOptions(args []string, b *directory.DomainBranding) error {
	for idx := range args {
		if err := applyBrandingOption(args[idx], b); err != nil {
			return err
		}
	}
	return nil
}

func applyBrandingOption(arg string, b *directory.DomainBranding) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("unknown option %q", arg)
	}
	targets := map[string]*string{
		"--name":              &b.AppName,
		"--logo":              &b.LogoURL,
		"--favicon":           &b.FaviconURL,
		"--login-bg":          &b.LoginBgURL,
		"--login-bg-color":    &b.LoginBgColor,
		"--color":             &b.PrimaryColor,
		"--accent":            &b.AccentColor,
		"--bg":                &b.BackgroundColor,
		"--surface":           &b.SurfaceColor,
		"--text":              &b.TextColor,
		"--sidebar":           &b.SidebarColor,
		"--border-color":      &b.BorderColor,
		"--muted-color":       &b.MutedColor,
		"--sidebar-text":      &b.SidebarTextColor,
		"--input-color":       &b.InputColor,
		"--button-text":       &b.ButtonTextColor,
		"--ring-color":        &b.RingColor,
		"--login-card-color":  &b.LoginCardColor,
		"--dark-primary":      &b.DarkPrimaryColor,
		"--dark-bg":           &b.DarkBackgroundColor,
		"--dark-surface":      &b.DarkSurfaceColor,
		"--dark-text":         &b.DarkTextColor,
		"--dark-border":       &b.DarkBorderColor,
		"--dark-muted":        &b.DarkMutedColor,
		"--dark-sidebar":      &b.DarkSidebarColor,
		"--dark-sidebar-text": &b.DarkSidebarTextColor,
		"--dark-input":        &b.DarkInputColor,
		"--dark-button-text":  &b.DarkButtonTextColor,
		"--dark-ring":         &b.DarkRingColor,
		"--dark-login-card":   &b.DarkLoginCardColor,
		"--radius":            &b.BorderRadius,
		"--font":              &b.FontFamily,
		"--login-card-radius": &b.LoginCardRadius,
		"--login-card-shadow": &b.LoginCardShadow,
		"--button-style":      &b.ButtonStyle,
		"--logo-align":        &b.LogoAlign,
		"--login-layout":      &b.LoginLayout,
		"--logo-size":         &b.LogoSize,
		"--sidebar-logo-mode": &b.SidebarLogoMode,
		"--footer":            &b.FooterText,
		"--privacy":           &b.PrivacyURL,
		"--terms":             &b.TermsURL,
		"--support":           &b.SupportURL,
		"--legal":             &b.LegalNotice,
	}
	dst, found := targets[k]
	if !found {
		return fmt.Errorf("unknown option %q", arg)
	}
	*dst = v
	return nil
}

func runSetDomainBranding(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-domain-branding: %v", err)
	}
	b, found, err := c.dir.GetDomainBranding(domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-branding: %v", err)
	}
	if len(c.args) == 2 {
		if !found {
			outf("no branding configured for domain %s\n", domain)
			return
		}
		outf("branding for %s: name=%q logo=%q favicon=%q color=%q accent=%q footer=%q privacy=%q terms=%q\n",
			domain, b.AppName, b.LogoURL, b.FaviconURL, b.PrimaryColor, b.AccentColor, b.FooterText, b.PrivacyURL, b.TermsURL)
		return
	}
	if err := parseBrandingOptions(c.args[2:], &b); err != nil {
		log.Fatalf("hermex-admin: set-domain-branding: %v", err)
	}
	if err := c.dir.SetDomainBranding(domain, b); err != nil {
		log.Fatalf("hermex-admin: set-domain-branding: %v", err)
	}
	outf("branding for domain %s updated\n", domain)
}

func runSetDomainSenderName(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-domain-sendername: %v", err)
	}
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

func parseDefaultsOptions(args []string, cd *directory.CreateDefaults) error {
	for idx := range args {
		if err := parseDomainDefaultArg(args[idx], &cd.User); err != nil {
			return err
		}
	}
	return nil
}

func parseDomainDefaultArg(arg string, u *directory.UserCreateDefaults) error {
	handled, err := parseDomainDefaultQuotaLang(arg, u)
	if err != nil || handled {
		return err
	}
	return parseGlobalDefaultBoolFlag(arg, u)
}

func parseDomainDefaultQuotaLang(arg string, u *directory.UserCreateDefaults) (bool, error) {
	quotas := []struct {
		prefix string
		target **int64
	}{
		{"--quota=", &u.StorageKB},
		{"--storage-mb=", &u.StorageKB},
		{"--receive-quota=", &u.ReceiveKB},
		{"--receive-mb=", &u.ReceiveKB},
		{"--send-quota=", &u.SendKB},
		{"--send-mb=", &u.SendKB},
	}
	for idx := range quotas {
		if val, ok := strings.CutPrefix(arg, quotas[idx].prefix); ok {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 0 {
				return true, fmt.Errorf("invalid quota %q", val)
			}
			kb := n * 1024
			*quotas[idx].target = &kb
			return true, nil
		}
	}
	if val, ok := strings.CutPrefix(arg, "--lang="); ok {
		u.Lang = &val
		return true, nil
	}
	return false, nil
}

func runSetDomainDefaults(c *cmdContext) {
	domain := c.args[1]
	domID, err := resolveDomainID(c.dir, domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	cd, found, err := c.dir.GetCreateDefaults(domID)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	if len(c.args) == 2 {
		if !found {
			outf("no domain creation defaults configured for %s\n", domain)
			return
		}
		raw, mErr := json.MarshalIndent(cd, "", "  ")
		if mErr != nil {
			log.Fatalf("hermex-admin: set-domain-defaults: %v", mErr)
		}
		outln(string(raw))
		return
	}
	if err := parseDefaultsOptions(c.args[2:], &cd); err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	if err := c.dir.SetCreateDefaults(domID, cd); err != nil {
		log.Fatalf("hermex-admin: set-domain-defaults: %v", err)
	}
	outf("creation defaults for domain %s updated\n", domain)
}

func runSetDomainSyncPolicy(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	if len(c.args) < 3 {
		printDomainSyncPolicy(c.dir, domain)
		return
	}
	p, err := parseSyncPolicyArg(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	res, err := c.dir.SetDomainSyncPolicy(domain, p)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: domain %q not found", domain)
	}
	outf("sync policy for domain %s updated\n", domain)
}

func printDomainSyncPolicy(dir *directory.SQLDirectory, domain string) {
	pol, err := dir.GetDomainSyncPolicy(domain)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-syncpolicy: %v", err)
	}
	outln(string(raw))
}

func parseSyncPolicyArg(raw string) (easpolicy.Policy, error) {
	var p easpolicy.Policy
	if raw == "none" || raw == "clear" {
		return p, nil
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return p, fmt.Errorf("invalid JSON: %w", err)
	}
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("invalid policy: %w", err)
	}
	return p, nil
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
	domain := c.args[1]
	if err := requireDomainOrAliasExists(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: list-dkim: %v", err)
	}
	keys, err := c.dir.ListDKIMKeys(domain)
	if err != nil {
		log.Fatalf("hermex-admin: list-dkim: %v", err)
	}
	if len(keys) == 0 {
		outln("no DKIM keys found")
		return
	}
	outf("%-20s %-12s %-8s %-8s %-8s %s\n", "SELECTOR", "STATUS", "TYPE", "ACTIVE", "ENABLED", "DNS-TXT")
	for idx := range keys {
		k := keys[idx]
		st := k.Status
		if st == "" {
			st = "active"
		}
		kt := k.KeyType
		if kt == "" {
			kt = "rsa"
		}
		outf("%-20s %-12s %-8s %-8t %-8t %s\n", k.Selector, st, kt, k.Active, k.Enabled, k.PublicTXT)
	}
}

func runSetDomainSpamThreshold(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomain(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-domain-spam-threshold: %v", err)
	}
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
	if err := requireDomainOrAliasExists(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: activate-dkim: %v", err)
	}
	if err := c.dir.SetActiveDKIMKey(domain, selector); err != nil {
		log.Fatalf("hermex-admin: activate-dkim: %v", err)
	}
	outf("active DKIM selector for %s set to %s\n", domain, selector)
}

func runShowDKIMMode(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := requireDomainOrAliasExists(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: show-dkim-mode: %v", err)
	}
	writeDKIMModeJSON(c.dir, "show-dkim-mode", domain)
}

func runSetDKIMMode(c *cmdContext) {
	domain := strings.ToLower(strings.TrimSpace(c.args[1]))
	mode := strings.ToLower(strings.TrimSpace(c.args[2]))
	if err := requireDomainOrAliasExists(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: set-dkim-mode: %v", err)
	}
	if err := c.dir.SetDKIMSigningMode(domain, mode); err != nil {
		log.Fatalf("hermex-admin: set-dkim-mode: %v", err)
	}
	writeDKIMModeJSON(c.dir, "set-dkim-mode", domain)
}

func writeDKIMModeJSON(dir *directory.SQLDirectory, cmd, domain string) {
	mode, err := dir.GetDKIMSigningMode(domain)
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	keys, kErr := dir.ListDKIMKeys(domain)
	if kErr != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, kErr)
	}
	active := make([]directory.DKIMKeyInfo, 0, 2)
	for i := range keys {
		if keys[i].Active && keys[i].Status != directory.DKIMStatusRetired {
			active = append(active, keys[i])
		}
	}
	writeDKIMCLIJSON(cmd, map[string]any{
		"domain":       domain,
		"signing_mode": mode,
		"active_keys":  active,
	})
}

func runDeleteDKIM(c *cmdContext) {
	domain := c.args[1]
	if err := requireDomainOrAliasExists(c.dir, domain); err != nil {
		log.Fatalf("hermex-admin: delete-dkim: %v", err)
	}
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

func runListCannedResponses(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: list-canned-responses: %v", err)
	}
	list, err := c.dir.ListDomainCannedResponses(domID)
	if err != nil {
		log.Fatalf("hermex-admin: list-canned-responses: %v", err)
	}
	if len(list) == 0 {
		outln("no canned responses found")
		return
	}
	outf("%-6s %-22s %-8s %-12s %-10s %-5s %-4s %-4s %s\n", "ID", "NAME", "SCOPE", "CATEGORY", "SHORTCUT", "HTML", "WS", "ATT", "SUBJECT")
	for i := range list {
		cr := list[i]
		outf("%-6d %-22s %-8s %-12s %-10s %-5t %-4d %-4d %s\n",
			cr.ID, cr.Name, cr.Scope, cr.Category, cr.Shortcut, cr.IsHTML, len(cr.WorkspaceIDs), len(cr.Attachments), cr.Subject)
	}
}

func splitCannedCLICSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseCannedFlag(cr *directory.CannedResponse, arg string) (bool, error) {
	if arg == "--html" {
		cr.IsHTML = true
		return true, nil
	}
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return false, fmt.Errorf("option %q must be --key=value or --html", arg)
	}
	return applyCannedKV(cr, k, v)
}

var cannedFlagSetters = map[string]func(*directory.CannedResponse, string){
	"--name":       func(cr *directory.CannedResponse, v string) { cr.Name = v },
	"--category":   func(cr *directory.CannedResponse, v string) { cr.Category = v },
	"--shortcut":   func(cr *directory.CannedResponse, v string) { cr.Shortcut = v },
	"--subject":    func(cr *directory.CannedResponse, v string) { cr.Subject = v },
	"--body":       func(cr *directory.CannedResponse, v string) { cr.Body = v },
	"--html":       func(cr *directory.CannedResponse, v string) { cr.IsHTML = strings.EqualFold(v, "true") || v == "1" },
	"--scope":      func(cr *directory.CannedResponse, v string) { cr.Scope = v },
	"--owner":      func(cr *directory.CannedResponse, v string) { cr.OwnerEmail = v },
	"--to":         func(cr *directory.CannedResponse, v string) { cr.DefaultTo = splitCannedCLICSV(v) },
	"--cc":         func(cr *directory.CannedResponse, v string) { cr.DefaultCc = splitCannedCLICSV(v) },
	"--bcc":        func(cr *directory.CannedResponse, v string) { cr.DefaultBcc = splitCannedCLICSV(v) },
	"--workspaces": func(cr *directory.CannedResponse, v string) { cr.WorkspaceIDs = splitCannedCLICSV(v) },
}

func applyCannedKV(cr *directory.CannedResponse, k, v string) (bool, error) {
	setter, ok := cannedFlagSetters[k]
	if !ok {
		return false, fmt.Errorf("unknown canned response option %q", k)
	}
	setter(cr, v)
	return true, nil
}

func applyCannedOptions(cr *directory.CannedResponse, args []string) error {
	for _, a := range args {
		if _, err := parseCannedFlag(cr, a); err != nil {
			return err
		}
	}
	return directory.ValidateCannedResponse(cr)
}

func runCreateCannedResponse(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: create-canned-response: %v", err)
	}
	cr := directory.CannedResponse{DomainID: domID}
	if err := applyCannedOptions(&cr, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: create-canned-response: %v", err)
	}
	id, err := c.dir.CreateDomainCannedResponse(cr)
	if err != nil {
		log.Fatalf("hermex-admin: create-canned-response: %v", err)
	}
	outf("created canned response %d (%s) for %s\n", id, cr.Name, c.args[1])
}

func findCannedByID(list []directory.CannedResponse, id int64) (directory.CannedResponse, bool) {
	for i := range list {
		if list[i].ID == id {
			return list[i], true
		}
	}
	return directory.CannedResponse{}, false
}

func runUpdateCannedResponse(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-canned-response: %v", err)
	}
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-canned-response: invalid id %q", c.args[2])
	}
	list, err := c.dir.ListDomainCannedResponses(domID)
	if err != nil {
		log.Fatalf("hermex-admin: update-canned-response: %v", err)
	}
	cr, ok := findCannedByID(list, id)
	if !ok {
		log.Fatalf("hermex-admin: update-canned-response: canned response %d not found", id)
	}
	if err := applyCannedOptions(&cr, c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: update-canned-response: %v", err)
	}
	if _, err := c.dir.UpdateDomainCannedResponse(cr); err != nil {
		log.Fatalf("hermex-admin: update-canned-response: %v", err)
	}
	outf("updated canned response %d (%s)\n", cr.ID, cr.Name)
}

func runDeleteCannedResponse(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-canned-response: %v", err)
	}
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-canned-response: invalid id %q", c.args[2])
	}
	deleted, err := c.dir.DeleteDomainCannedResponse(domID, id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-canned-response: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-canned-response: canned response %d not found", id)
	}
	outf("deleted canned response %d\n", id)
}

func runListCannedAttachments(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: list-canned-attachments: %v", err)
	}
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: list-canned-attachments: invalid id %q", c.args[2])
	}
	cr, found, err := c.dir.GetCannedResponse(domID, id)
	if err != nil {
		log.Fatalf("hermex-admin: list-canned-attachments: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: list-canned-attachments: canned response %d not found", id)
	}
	if len(cr.Attachments) == 0 {
		outln("no attachments found")
		return
	}
	outf("%-6s %-32s %-26s %s\n", "ID", "FILENAME", "TYPE", "BYTES")
	for i := range cr.Attachments {
		a := cr.Attachments[i]
		outf("%-6d %-32s %-26s %d\n", a.ID, a.Filename, a.ContentType, a.SizeBytes)
	}
}

func parseCannedAttachFlags(args []string) (filePath, name string, err error) {
	for _, arg := range args {
		k, v, ok := strings.Cut(arg, "=")
		if !ok {
			return "", "", fmt.Errorf("option %q must be --file=<path> or --name=<filename>", arg)
		}
		switch k {
		case "--file":
			filePath = v
		case "--name":
			name = v
		default:
			return "", "", fmt.Errorf("unknown option %q", k)
		}
	}
	if filePath == "" {
		return "", "", fmt.Errorf("--file=<path> is required")
	}
	if name == "" {
		name = filepath.Base(filePath)
	}
	return filePath, name, nil
}

func runAddCannedAttachment(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: add-canned-attachment: %v", err)
	}
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: add-canned-attachment: invalid id %q", c.args[2])
	}
	filePath, name, err := parseCannedAttachFlags(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: add-canned-attachment: %v", err)
	}
	// #nosec G304 -- operator CLI file argument
	data, err := os.ReadFile(filePath)
	if err != nil {
		log.Fatalf("hermex-admin: add-canned-attachment: %v", err)
	}
	att, err := c.dir.AddCannedResponseAttachment(domID, id, name, data)
	if err != nil {
		log.Fatalf("hermex-admin: add-canned-attachment: %v", err)
	}
	outf("added attachment %d (%s, %d bytes) to canned response %d\n", att.ID, att.Filename, att.SizeBytes, id)
}

func runDeleteCannedAttachment(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-canned-attachment: %v", err)
	}
	id, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-canned-attachment: invalid id %q", c.args[2])
	}
	attID, err := strconv.ParseInt(c.args[3], 10, 64)
	if err != nil || attID <= 0 {
		log.Fatalf("hermex-admin: delete-canned-attachment: invalid attachment id %q", c.args[3])
	}
	deleted, err := c.dir.DeleteCannedResponseAttachment(domID, id, attID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-canned-attachment: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-canned-attachment: attachment %d not found", attID)
	}
	outf("deleted attachment %d from canned response %d\n", attID, id)
}
