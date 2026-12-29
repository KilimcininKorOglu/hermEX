package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var archivePolicyCommands = []command{
	{
		name:    "show-archive-policy",
		note:    "show global encrypted archive and zip-bomb policy settings",
		minArgs: 0, maxArgs: 0, run: runShowArchivePolicy,
	},
	{
		name: "set-archive-policy", args: "[--enabled=on|off] [--encrypted-action=A] [--bomb-action=A] [--max-ratio=N] [--max-bytes=N] [--max-entries=N] [--max-depth=N] [--exempt-office=on|off]",
		note:    "update global encrypted archive and zip-bomb policy settings",
		minArgs: 1, maxArgs: 9, run: runSetArchivePolicy,
	},
	{
		name: "show-domain-archive-policy", args: "<domain>",
		note:    "show domain archive policy override and effective settings",
		minArgs: 2, maxArgs: 2, run: runShowDomainArchivePolicy,
	},
	{
		name: "set-domain-archive-policy", args: "<domain> [--enabled=on|off] [--encrypted-action=A] [--bomb-action=A] [--max-ratio=N] [--max-bytes=N] [--max-entries=N] [--max-depth=N] [--exempt-office=on|off]",
		note:    "set custom encrypted archive and zip-bomb policy override for one domain",
		minArgs: 2, maxArgs: 10, run: runSetDomainArchivePolicy,
	},
	{
		name: "reset-domain-archive-policy", args: "<domain>",
		note:    "remove a domain archive policy override so it inherits global defaults",
		minArgs: 2, maxArgs: 2, run: runResetDomainArchivePolicy,
	},
}

func init() {
	commands = append(commands, archivePolicyCommands...)
}

func printArchiveJSON(cmd string, val any) {
	out, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	outln(string(out))
}

func runShowArchivePolicy(c *cmdContext) {
	cfg, err := c.dir.GetArchivePolicySettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-archive-policy: %v", err)
	}
	printArchiveJSON("show-archive-policy", cfg)
}

func runSetArchivePolicy(c *cmdContext) {
	cfg, err := c.dir.GetArchivePolicySettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-archive-policy: %v", err)
	}
	if err := applyArchivePolicyFlags(&cfg, c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: set-archive-policy: %v", err)
	}
	if err := c.dir.SetArchivePolicySettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-archive-policy: %v", err)
	}
	printArchiveJSON("set-archive-policy", cfg)
}

func runShowDomainArchivePolicy(c *cmdContext) {
	dom := strings.ToLower(strings.TrimSpace(c.args[1]))
	id, ok, err := c.dir.DomainID(dom)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-archive-policy: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-domain-archive-policy: domain %q not found", dom)
	}
	ov, hasOv, err := c.dir.GetDomainArchivePolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-archive-policy: %v", err)
	}
	eff := ov
	if !hasOv {
		eff, err = c.dir.GetArchivePolicySettings()
		if err != nil {
			log.Fatalf("hermex-admin: show-domain-archive-policy: %v", err)
		}
	}
	printArchiveJSON("show-domain-archive-policy", map[string]any{
		"domain": dom, "domain_id": id, "has_override": hasOv, "override": ov, "effective": eff,
	})
}

func runSetDomainArchivePolicy(c *cmdContext) {
	dom := strings.ToLower(strings.TrimSpace(c.args[1]))
	id, ok, err := c.dir.DomainID(dom)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-archive-policy: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-domain-archive-policy: domain %q not found", dom)
	}
	cfg, hasOv, err := c.dir.GetDomainArchivePolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-archive-policy: %v", err)
	}
	if !hasOv {
		cfg, err = c.dir.GetArchivePolicySettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-domain-archive-policy: %v", err)
		}
	}
	if err := applyArchivePolicyFlags(&cfg, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: set-domain-archive-policy: %v", err)
	}
	if err := c.dir.SetDomainArchivePolicy(id, cfg); err != nil {
		log.Fatalf("hermex-admin: set-domain-archive-policy: %v", err)
	}
	printArchiveJSON("set-domain-archive-policy", map[string]any{
		"domain": dom, "domain_id": id, "has_override": true, "override": cfg, "effective": cfg,
	})
}

func runResetDomainArchivePolicy(c *cmdContext) {
	dom := strings.ToLower(strings.TrimSpace(c.args[1]))
	id, ok, err := c.dir.DomainID(dom)
	if err != nil {
		log.Fatalf("hermex-admin: reset-domain-archive-policy: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: reset-domain-archive-policy: domain %q not found", dom)
	}
	removed, err := c.dir.DeleteDomainArchivePolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: reset-domain-archive-policy: %v", err)
	}
	outf("domain %s archive policy override reset (removed=%v)\n", dom, removed)
}

func applyArchivePolicyFlags(cfg *directory.ArchivePolicySettings, args []string) error {
	for i := range args {
		if err := applyOneArchivePolicyFlag(cfg, args[i]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneArchivePolicyFlag(cfg *directory.ArchivePolicySettings, arg string) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("unknown option %q", arg)
	}
	switch key {
	case "--enabled":
		cfg.Enabled = parseArchiveBool(val)
	case "--exempt-office":
		cfg.ExemptOfficeEncrypted = parseArchiveBool(val)
	case "--encrypted-action":
		cfg.EncryptedAction = strings.TrimSpace(val)
	case "--bomb-action":
		cfg.BombAction = strings.TrimSpace(val)
	case "--max-ratio", "--max-bytes", "--max-entries", "--max-depth":
		return applyArchiveIntFlag(cfg, key, val)
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func applyArchiveIntFlag(cfg *directory.ArchivePolicySettings, key, val string) error {
	n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return fmt.Errorf("invalid %s %q", key, val)
	}
	switch key {
	case "--max-ratio":
		cfg.MaxRatio = int(n)
	case "--max-bytes":
		cfg.MaxUncompressedBytes = n
	case "--max-entries":
		cfg.MaxEntries = int(n)
	case "--max-depth":
		cfg.MaxDepth = int(n)
	}
	return nil
}

func parseArchiveBool(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	return low == "on" || low == "true" || low == "1"
}
