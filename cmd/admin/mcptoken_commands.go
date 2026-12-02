package main

import (
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var mcpTokenCommands = []command{
	{
		name:    "create-mcp-token",
		args:    "<email> <name> [--scope=read|read_write] [--expires-days=N]",
		note:    "create a Bearer token for Streamable HTTP MCP access",
		minArgs: 3,
		maxArgs: 5,
		run:     runCreateMCPToken,
	},
	{
		name:    "list-mcp-tokens",
		args:    "[email]",
		note:    "list MCP tokens (all or for one admin account)",
		minArgs: 1,
		maxArgs: 2,
		run:     runListMCPTokens,
	},
	{
		name:    "revoke-mcp-token",
		args:    "<id>",
		note:    "revoke an MCP token by its numeric ID",
		minArgs: 2,
		maxArgs: 2,
		run:     runRevokeMCPToken,
	},
}

func init() {
	commands = append(commands, mcpTokenCommands...)
}

func parseCreateMCPTokenArgs(args []string) (email, name, scope string, expiresDays int) {
	email = args[0]
	name = args[1]
	scope = directory.MCPScopeRead
	for _, a := range args[2:] {
		if val, ok := strings.CutPrefix(a, "--scope="); ok {
			scope = val
			continue
		}
		if val, ok := strings.CutPrefix(a, "--expires-days="); ok {
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				log.Fatalf("hermex-admin: create-mcp-token: invalid --expires-days %q", val)
			}
			expiresDays = n
			continue
		}
		log.Fatalf("hermex-admin: create-mcp-token: unknown option %q", a)
	}
	return email, name, scope, expiresDays
}

func runCreateMCPToken(c *cmdContext) {
	email, name, scope, days := parseCreateMCPTokenArgs(c.args[1:])
	if !directory.ValidMCPScope(scope) {
		log.Fatalf("hermex-admin: create-mcp-token: scope must be 'read' or 'read_write'")
	}
	uid, ok, err := c.dir.UserID(email)
	if err != nil {
		log.Fatalf("hermex-admin: create-mcp-token: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: create-mcp-token: user %s not found", email)
	}
	perms, pErr := c.dir.EffectivePermissions(uid)
	if pErr != nil {
		log.Fatalf("hermex-admin: create-mcp-token: check permissions: %v", pErr)
	}
	if len(perms) == 0 {
		log.Fatalf("hermex-admin: create-mcp-token: user %s has no admin permissions", email)
	}
	var exp int64
	if days > 0 {
		exp = time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	}
	raw, info, err := c.dir.CreateMCPToken(uid, name, scope, exp)
	if err != nil {
		log.Fatalf("hermex-admin: create-mcp-token: %v", err)
	}
	outf("ID:     %d\n", info.ID)
	outf("Owner:  %s\n", info.Username)
	outf("Name:   %s\n", info.Name)
	outf("Scope:  %s\n", info.Scope)
	outf("Token:  %s\n", raw)
}

func runListMCPTokens(c *cmdContext) {
	var uid int64
	all := true
	if len(c.args) == 2 {
		all = false
		var ok bool
		var err error
		uid, ok, err = c.dir.UserID(c.args[1])
		if err != nil {
			log.Fatalf("hermex-admin: list-mcp-tokens: %v", err)
		}
		if !ok {
			log.Fatalf("hermex-admin: list-mcp-tokens: user %s not found", c.args[1])
		}
	}
	items, err := c.dir.ListMCPTokens(uid, all)
	if err != nil {
		log.Fatalf("hermex-admin: list-mcp-tokens: %v", err)
	}
	outf("%-6s %-30s %-16s %-12s %-20s\n", "ID", "OWNER", "PREFIX", "SCOPE", "NAME")
	for _, it := range items {
		outf("%-6d %-30s %-16s %-12s %-20s\n", it.ID, it.Username, it.Prefix, it.Scope, it.Name)
	}
}

func runRevokeMCPToken(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: revoke-mcp-token: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteMCPToken(id, 0, true)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-mcp-token: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: revoke-mcp-token: token %d not found", id)
	}
	outf("mcp token %d revoked\n", id)
}
