package main

import (
	"fmt"
	"log"
	"strings"

	"hermex/internal/directory"
)

var lmtpCommands = []command{
	{
		name:    "show-lmtp-settings",
		note:    "show RFC 2033 LMTP server policy as JSON",
		minArgs: 0, maxArgs: 0,
		run: runShowLMTPSettings,
	},
	{
		name:    "set-lmtp-settings",
		args:    "[--enabled=on|off] [--auth-required=on|off] [--require-tls=on|off] [--allowed-cidrs=CIDR1,CIDR2]",
		note:    "update RFC 2033 LMTP server policy",
		minArgs: 1, maxArgs: 5,
		run: runSetLMTPSettings,
	},
}

func init() {
	commands = append(commands, lmtpCommands...)
}

func runShowLMTPSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetLMTPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-lmtp-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultLMTPSettings()
	}
	printJSONCLI("show-lmtp-settings", directory.NormalizeLMTPSettings(cfg))
}

func runSetLMTPSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetLMTPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-lmtp-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultLMTPSettings()
	}
	for _, arg := range c.args[1:] {
		if err := applyLMTPSettingFlag(&cfg, arg); err != nil {
			log.Fatalf("hermex-admin: set-lmtp-settings: %v", err)
		}
	}
	cfg = directory.NormalizeLMTPSettings(cfg)
	if err := c.dir.SetLMTPSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-lmtp-settings: %v", err)
	}
	printJSONCLI("set-lmtp-settings", cfg)
}

func applyLMTPSettingFlag(cfg *directory.LMTPSettings, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	switch k {
	case "--allowed-cidrs":
		cfg.AllowedCIDRs = parseLMTPCLICIDRs(v)
		return nil
	case "--enabled", "--auth-required", "--require-tls":
		b, err := parseOnOffBool(v)
		if err != nil {
			return err
		}
		assignLMTPBool(cfg, k, b)
		return nil
	default:
		return fmt.Errorf("unknown option %q", k)
	}
}

func assignLMTPBool(cfg *directory.LMTPSettings, k string, b bool) {
	switch k {
	case "--enabled":
		cfg.Enabled = b
	case "--auth-required":
		cfg.AuthRequired = b
	case "--require-tls":
		cfg.RequireTLS = b
	}
}

func parseLMTPCLICIDRs(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
