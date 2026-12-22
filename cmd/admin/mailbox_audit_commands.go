package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var mailboxAuditCommands = []command{
	{
		name:    "search-mailbox-audit",
		args:    "[--mailbox=<addr>] [--actor=<addr>] [--actor-type=<type>] [--action=<act>] [--source=<src>] [--from=<ts>] [--to=<ts>] [--q=<text>] [--limit=<n>] [--offset=<n>]",
		note:    "search mailbox access audit events (read, move, delete, export, send_as, send_on_behalf)",
		minArgs: 1, maxArgs: 11,
		run: runSearchMailboxAuditCLI,
	},
	{
		name:    "show-mailbox-audit-settings",
		args:    "",
		note:    "show global mailbox access audit settings",
		minArgs: 0, maxArgs: 0,
		run: runShowMailboxAuditSettingsCLI,
	},
	{
		name:    "set-mailbox-audit-settings",
		args:    "[--enabled=true|false] [--delegate-read=true|false] [--delegate-move=true|false] [--delegate-delete=true|false] [--delegate-export=true|false] [--delegate-send=true|false] [--admin-access=true|false] [--owner-access=true|false] [--owner-read=true|false] [--owner-move=true|false] [--owner-delete=true|false] [--owner-export=true|false]",
		note:    "update global mailbox access audit settings",
		minArgs: 1, maxArgs: 13,
		run: runSetMailboxAuditSettingsCLI,
	},
}

func init() {
	commands = append(commands, mailboxAuditCommands...)
}

func runSearchMailboxAuditCLI(c *cmdContext) {
	f := directory.AuditFilter{AllScopes: true, Category: "mailbox", Limit: 100}
	for _, arg := range c.args[1:] {
		if err := applyMailboxAuditCLIFlag(arg, &f); err != nil {
			log.Fatalf("hermex-admin: search-mailbox-audit: %v", err)
		}
	}
	items, total, err := c.dir.ListMailboxAuditEntries(f)
	if err != nil {
		log.Fatalf("hermex-admin: search-mailbox-audit: %v", err)
	}
	printJSONCLI("search-mailbox-audit", map[string]any{"entries": items, "total": total})
}

func applyMailboxAuditCLIFlag(arg string, f *directory.AuditFilter) error {
	if val, ok := strings.CutPrefix(arg, "--mailbox="); ok {
		f.Target = strings.TrimSpace(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--actor-type="); ok {
		f.ActorType = strings.TrimSpace(val)
		return nil
	}
	if applyAuditStringFlag(arg, f) {
		return nil
	}
	return applyMailboxAuditMetaFlag(arg, f)
}

func applyMailboxAuditMetaFlag(arg string, f *directory.AuditFilter) error {
	if val, ok := strings.CutPrefix(arg, "--from="); ok {
		ts, err := parseAuditCLITime(val)
		if err != nil {
			return err
		}
		f.Since = ts
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--to="); ok {
		ts, err := parseAuditCLITime(val)
		if err != nil {
			return err
		}
		f.Until = ts
		return nil
	}
	return applyMailboxAuditPageFlag(arg, f)
}

func applyMailboxAuditPageFlag(arg string, f *directory.AuditFilter) error {
	if val, ok := strings.CutPrefix(arg, "--limit="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return err
		}
		f.Limit = n
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--offset="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return err
		}
		f.Offset = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runShowMailboxAuditSettingsCLI(c *cmdContext) {
	cfg, _, err := c.dir.GetMailboxAuditSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-mailbox-audit-settings: %v", err)
	}
	printJSONCLI("show-mailbox-audit-settings", cfg)
}

func runSetMailboxAuditSettingsCLI(c *cmdContext) {
	cfg, _, err := c.dir.GetMailboxAuditSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-mailbox-audit-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applyMailboxAuditSettingFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-mailbox-audit-settings: %v", err)
		}
	}
	if err := c.dir.SetMailboxAuditSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-mailbox-audit-settings: %v", err)
	}
	printJSONCLI("set-mailbox-audit-settings", cfg)
}

func applyMailboxAuditSettingFlag(arg string, cfg *directory.MailboxAuditSettings) error {
	bools := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--delegate-read=", &cfg.DelegateRead},
		{"--delegate-move=", &cfg.DelegateMove},
		{"--delegate-delete=", &cfg.DelegateDelete},
		{"--delegate-export=", &cfg.DelegateExport},
		{"--delegate-send=", &cfg.DelegateSend},
		{"--admin-access=", &cfg.AdminAccess},
		{"--owner-access=", &cfg.OwnerAccess},
		{"--owner-read=", &cfg.OwnerRead},
		{"--owner-move=", &cfg.OwnerMove},
		{"--owner-delete=", &cfg.OwnerDelete},
		{"--owner-export=", &cfg.OwnerExport},
	}
	for _, sp := range bools {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			b, err := strconv.ParseBool(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid boolean for %s: %q", sp.prefix, val)
			}
			*sp.dst = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}
