package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var userMCPCommands = []command{
	{
		name:    "show-user-mcp-settings",
		args:    "",
		note:    "show global personal MCP (/mcp/user) governance settings",
		minArgs: 0, maxArgs: 0,
		run: runShowUserMCPSettings,
	},
	{
		name:    "set-user-mcp-settings",
		args:    "[--enabled=true|false] [--allow-send=true|false] [--allow-shared=true|false] [--allow-public-folders=true|false] [--rate-limit=1..600] [--max-ttl-days=1..365] [--max-body-bytes=4096..524288]",
		note:    "configure global personal MCP (/mcp/user) governance policy",
		minArgs: 1, maxArgs: 8,
		run: runSetUserMCPSettings,
	},
	{
		name:    "list-user-mcp-tokens",
		args:    "",
		note:    "list all personal MCP Bearer tokens across users",
		minArgs: 0, maxArgs: 0,
		run: runListUserMCPTokens,
	},
	{
		name:    "revoke-user-mcp-token",
		args:    "<token-id>",
		note:    "revoke a personal MCP Bearer token by ID",
		minArgs: 2, maxArgs: 2,
		run: runRevokeUserMCPToken,
	},
}

func init() {
	commands = append(commands, userMCPCommands...)
}

func runShowUserMCPSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetUserMCPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-user-mcp-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultUserMCPSettings()
	}
	printJSONCLI("show-user-mcp-settings", cfg)
}

func runSetUserMCPSettings(c *cmdContext) {
	cfg, found, err := c.dir.GetUserMCPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-user-mcp-settings: %v", err)
	}
	if !found {
		cfg = directory.DefaultUserMCPSettings()
	}
	for _, arg := range c.args[1:] {
		if err := parseUserMCPFlagCLI(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-user-mcp-settings: %v", err)
		}
	}
	if err := c.dir.SetUserMCPSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-user-mcp-settings: %v", err)
	}
	printJSONCLI("set-user-mcp-settings", cfg)
}

func parseUserMCPFlagCLI(arg string, cfg *directory.UserMCPSettings) error {
	ints := []struct {
		prefix string
		dst    *int
	}{
		{"--rate-limit=", &cfg.RateLimitPerMin},
		{"--max-ttl-days=", &cfg.MaxTokenTTLDays},
		{"--max-body-bytes=", &cfg.MaxBodyBytes},
	}
	for _, sp := range ints {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil {
				return fmt.Errorf("invalid integer for %s: %q", sp.prefix, val)
			}
			*sp.dst = n
			return nil
		}
	}
	return parseUserMCPBoolCLI(arg, cfg)
}

func parseUserMCPBoolCLI(arg string, cfg *directory.UserMCPSettings) error {
	bools := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--allow-send=", &cfg.AllowSend},
		{"--allow-shared=", &cfg.AllowShared},
		{"--allow-public-folders=", &cfg.AllowPublicFolders},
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

func runListUserMCPTokens(c *cmdContext) {
	items, err := c.dir.ListUserMCPTokens(0, true)
	if err != nil {
		log.Fatalf("hermex-admin: list-user-mcp-tokens: %v", err)
	}
	printJSONCLI("list-user-mcp-tokens", map[string]any{"tokens": items})
}

func runRevokeUserMCPToken(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: revoke-user-mcp-token: invalid token id %q", c.args[1])
	}
	ok, err := c.dir.DeleteUserMCPToken(id, 0, true)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-user-mcp-token: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: revoke-user-mcp-token: token %d not found", id)
	}
	printJSONCLI("revoke-user-mcp-token", map[string]any{"id": id, "revoked": true})
}
