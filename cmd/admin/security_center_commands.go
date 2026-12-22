package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var securityCenterCommands = []command{
	{name: "show-security-center-settings", args: "", note: "show global security center and login history policy", minArgs: 0, maxArgs: 0, run: runShowSecCenterSettings},
	{
		name:    "set-security-center-settings",
		args:    "[--enabled=true|false] [--geoip-mmdb=<path>] [--alert-email=true|false] [--fail-threshold=1..50] [--window-min=1..1440] [--retention-days=1..3650] [--dedup-sec=0..3600]",
		note:    "update global security center and login history policy",
		minArgs: 1, maxArgs: 8,
		run: runSetSecCenterSettings,
	},
	{name: "list-login-history", args: "[--email=<addr>] [--protocol=<p>] [--outcome=<o>] [--alerts-only] [--limit=<n>]", note: "list cross-protocol login history", minArgs: 1, maxArgs: 6, run: runListLoginHistoryCLI},
	{name: "revoke-all-access", args: "<email>", note: "revoke all sessions, OAuth grants, app passwords, and personal MCP tokens for an account", minArgs: 2, maxArgs: 2, run: runRevokeAllAccessCLI},
	{name: "run-login-alert-sweep", args: "", note: "prune expired login history rows older than retention_days", minArgs: 0, maxArgs: 0, run: runLoginAlertSweepCLI},
}

func init() {
	commands = append(commands, securityCenterCommands...)
}

func runShowSecCenterSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetSecurityCenterSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-security-center-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultSecurityCenterSettings()
	}
	printJSONCLI("show-security-center-settings", cfg)
}

func runSetSecCenterSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetSecurityCenterSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-security-center-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultSecurityCenterSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseSecCenterFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-security-center-settings: %v", err)
		}
	}
	if err := c.dir.SetSecurityCenterSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-security-center-settings: %v", err)
	}
	printJSONCLI("set-security-center-settings", cfg)
}

func parseSecCenterFlag(arg string, cfg *directory.SecurityCenterSettings) error {
	if val, ok := strings.CutPrefix(arg, "--geoip-mmdb="); ok {
		cfg.GeoIPMMDBPath = val
		return nil
	}
	if matched, err := parseSecCenterIntFlag(arg, cfg); matched {
		return err
	}
	return parseSecCenterBoolFlag(arg, cfg)
}

func parseSecCenterIntFlag(arg string, cfg *directory.SecurityCenterSettings) (bool, error) {
	ints := []struct {
		prefix string
		dst    *int
	}{
		{"--fail-threshold=", &cfg.SuspiciousFailThreshold},
		{"--window-min=", &cfg.SuspiciousWindowMin},
		{"--retention-days=", &cfg.RetentionDays},
		{"--dedup-sec=", &cfg.DedupWindowSec},
	}
	for _, sp := range ints {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return true, fmt.Errorf("invalid integer for %s: %q", sp.prefix, val)
			}
			*sp.dst = n
			return true, nil
		}
	}
	return false, nil
}

func parseSecCenterBoolFlag(arg string, cfg *directory.SecurityCenterSettings) error {
	bools := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--alert-email=", &cfg.AlertEmailEnabled},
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

func runListLoginHistoryCLI(c *cmdContext) {
	f := directory.LoginHistoryFilter{Limit: 50}
	for _, arg := range c.args[1:] {
		if err := applyLoginHistoryCLIArg(arg, &f); err != nil {
			log.Fatalf("hermex-admin: list-login-history: %v", err)
		}
	}
	items, err := c.dir.ListLoginHistory(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-login-history: %v", err)
	}
	printJSONCLI("list-login-history", map[string]any{"events": items})
}

func applyLoginHistoryCLIArg(arg string, f *directory.LoginHistoryFilter) error {
	switch {
	case arg == "--alerts-only":
		f.AlertsOnly = true
	case strings.HasPrefix(arg, "--email="):
		f.Email = strings.TrimPrefix(arg, "--email=")
	case strings.HasPrefix(arg, "--protocol="):
		f.Protocol = strings.TrimPrefix(arg, "--protocol=")
	case strings.HasPrefix(arg, "--outcome="):
		f.Outcome = strings.TrimPrefix(arg, "--outcome=")
	case strings.HasPrefix(arg, "--limit="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
		if err != nil {
			return err
		}
		f.Limit = n
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runRevokeAllAccessCLI(c *cmdContext) {
	email := strings.ToLower(strings.TrimSpace(c.args[1]))
	if _, found, err := c.dir.UserID(email); err != nil || !found {
		log.Fatalf("hermex-admin: revoke-all-access: user %q not found", email)
	}
	sum, err := c.dir.RevokeAllUserAccess(email, "")
	if err != nil {
		log.Fatalf("hermex-admin: revoke-all-access: %v", err)
	}
	printJSONCLI("revoke-all-access", map[string]any{"email": email, "revoked": sum})
}

func runLoginAlertSweepCLI(c *cmdContext) {
	cfg, found, err := c.dir.GetSecurityCenterSettings()
	if err != nil {
		log.Fatalf("hermex-admin: run-login-alert-sweep: %v", err)
	}
	if !found {
		cfg = directory.DefaultSecurityCenterSettings()
	}
	cutoff := time.Now().Unix() - int64(cfg.RetentionDays)*86400
	purged, err := c.dir.PurgeOldLoginHistory(cutoff)
	if err != nil {
		log.Fatalf("hermex-admin: run-login-alert-sweep: %v", err)
	}
	printJSONCLI("run-login-alert-sweep", map[string]any{"purged": purged})
}
