package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var aliasRequestCommands = []command{
	{
		name:    "show-alias-request-settings",
		note:    "show Webmail self-service alias request policy settings",
		minArgs: 0, maxArgs: 0,
		run: runShowAliasRequestSettingsCLI,
	},
	{
		name:    "set-alias-request-settings",
		args:    "[--enabled=on|off] [--allow-temporary=on|off] [--max-pending=N] [--max-temporary-days=N] [--request-ttl-hours=N]",
		note:    "update Webmail self-service alias request policy settings",
		minArgs: 1, maxArgs: 6,
		run: runSetAliasRequestSettingsCLI,
	},
	{
		name:    "sweep-expired-aliases",
		note:    "delete expired temporary aliases immediately",
		minArgs: 0, maxArgs: 0,
		run: runSweepExpiredAliasesCLI,
	},
}

func init() {
	commands = append(commands, aliasRequestCommands...)
}

func runShowAliasRequestSettingsCLI(c *cmdContext) {
	cfg, found, err := c.dir.GetAliasRequestSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-alias-request-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultAliasRequestSettings()
	}
	printJSONCLI("show-alias-request-settings", cfg)
}

func runSetAliasRequestSettingsCLI(c *cmdContext) {
	cfg, found, err := c.dir.GetAliasRequestSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-alias-request-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultAliasRequestSettings()
	}
	for _, arg := range c.args[1:] {
		if err := applyAliasRequestSettingFlag(&cfg, arg); err != nil {
			log.Fatalf("hermex-admin: set-alias-request-settings: %v", err)
		}
	}
	if err := c.dir.SetAliasRequestSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-alias-request-settings: %v", err)
	}
	printJSONCLI("set-alias-request-settings", cfg)
}

func applyAliasRequestSettingFlag(cfg *directory.AliasRequestSettings, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	switch k {
	case "--enabled":
		b, err := parseOnOffBool(v)
		if err != nil {
			return err
		}
		cfg.Enabled = b
	case "--allow-temporary":
		b, err := parseOnOffBool(v)
		if err != nil {
			return err
		}
		cfg.AllowTemporary = b
	default:
		return applyAliasRequestIntFlag(cfg, k, v)
	}
	return nil
}

func applyAliasRequestIntFlag(cfg *directory.AliasRequestSettings, k, v string) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("invalid integer %q", v)
	}
	switch k {
	case "--max-pending":
		cfg.MaxPendingPerUser = n
	case "--max-temporary-days":
		cfg.MaxTemporaryDays = n
	case "--request-ttl-hours":
		cfg.RequestTTLHours = n
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func runSweepExpiredAliasesCLI(c *cmdContext) {
	removed, err := c.dir.SweepExpiredAliases(time.Now())
	if err != nil {
		log.Fatalf("hermex-admin: sweep-expired-aliases: %v", err)
	}
	printJSONCLI("sweep-expired-aliases", map[string]int64{"removed": removed})
}
