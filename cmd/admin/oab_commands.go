package main

import (
	"context"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/oab"
)

var oabCommands = []command{
	{
		name:    "oab-status",
		args:    "[scope-type] [scope-id]",
		note:    "print Offline Address Book settings, tenant container GUIDs, URLs, and OAL sequence status as JSON",
		minArgs: 1, maxArgs: 3,
		run: runOABStatus,
	},
	{
		name:    "set-oab-settings",
		args:    "<enabled> <refresh-minutes> [diff-retention]",
		note:    "configure automatic OAB generation (true|false), refresh interval in minutes (5-1440), and diff retention (0-30)",
		minArgs: 3, maxArgs: 4,
		run: runSetOABSettings,
	},
	{
		name:    "rebuild-oab",
		args:    "[scope-type] [scope-id] [force]",
		note:    "rebuild OAB bundles now for all active tenants or one scope (optionally pass 'force')",
		minArgs: 1, maxArgs: 4,
		run: runRebuildOAB,
	},
}

func init() {
	commands = append(commands, oabCommands...)
}

type cliOABStatus struct {
	Settings directory.OABSettings      `json:"settings"`
	Tenants  []directory.OABTenantState `json:"tenants"`
}

func effectiveCLIOABSettings(c *cmdContext) directory.OABSettings {
	st, found, err := c.dir.GetOABSettings()
	if err != nil {
		log.Fatalf("hermex-admin: read oab settings: %v", err)
	}
	if !found {
		return directory.OABSettings{
			Enabled:        true,
			RefreshMinutes: directory.DefaultOABRefreshMinutes,
			DiffRetention:  directory.DefaultOABDiffRetention,
		}
	}
	return st
}

func enrichCLIOABURLs(hostname string, tenants []directory.OABTenantState) []directory.OABTenantState {
	host := strings.TrimSpace(hostname)
	out := make([]directory.OABTenantState, len(tenants))
	for i := range tenants {
		out[i] = tenants[i]
		if host != "" && out[i].OABGUID != "" {
			out[i].OABURL = "https://" + host + "/oab/" + out[i].OABGUID + "/"
		}
	}
	return out
}

func parseCLIOABScopeArgs(args []string, cmdName string) (scopeType string, scopeID int64) {
	if len(args) == 0 {
		return "", 0
	}
	scopeType = strings.ToLower(strings.TrimSpace(args[0]))
	if scopeType != directory.RuleScopeOrg && scopeType != directory.RuleScopeDomain {
		log.Fatalf("hermex-admin: %s: scope-type must be org or domain", cmdName)
	}
	if len(args) > 1 {
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || id <= 0 {
			log.Fatalf("hermex-admin: %s: invalid scope-id %q", cmdName, args[1])
		}
		scopeID = id
	}
	return scopeType, scopeID
}

func filterCLIOABTenants(tenants []directory.OABTenantState, scopeType string, scopeID int64) []directory.OABTenantState {
	out := make([]directory.OABTenantState, 0, len(tenants))
	for i := range tenants {
		if scopeType != "" && tenants[i].ScopeType != scopeType {
			continue
		}
		if scopeID > 0 && tenants[i].ScopeID != scopeID {
			continue
		}
		out = append(out, tenants[i])
	}
	return out
}

func runOABStatus(c *cmdContext) {
	scopeType, scopeID := parseCLIOABScopeArgs(c.args[1:], "oab-status")
	settings := effectiveCLIOABSettings(c)
	tenants, err := c.dir.ListOABTenants()
	if err != nil {
		log.Fatalf("hermex-admin: oab-status: %v", err)
	}
	filtered := filterCLIOABTenants(tenants, scopeType, scopeID)
	printCLIJSON(cliOABStatus{
		Settings: settings,
		Tenants:  enrichCLIOABURLs(c.cfg.Hostname, filtered),
	})
}

func runSetOABSettings(c *cmdContext) {
	enabled, err := strconv.ParseBool(strings.TrimSpace(c.args[1]))
	if err != nil {
		log.Fatalf("hermex-admin: set-oab-settings: invalid enabled %q", c.args[1])
	}
	refresh, err := strconv.Atoi(strings.TrimSpace(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: set-oab-settings: invalid refresh-minutes %q", c.args[2])
	}
	diffRet := directory.DefaultOABDiffRetention
	if len(c.args) > 3 {
		diffRet, err = strconv.Atoi(strings.TrimSpace(c.args[3]))
		if err != nil {
			log.Fatalf("hermex-admin: set-oab-settings: invalid diff-retention %q", c.args[3])
		}
	}
	st := directory.OABSettings{Enabled: enabled, RefreshMinutes: refresh, DiffRetention: diffRet}
	if err := c.dir.SetOABSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-oab-settings: %v", err)
	}
	printCLIJSON(effectiveCLIOABSettings(c))
}

func parseRebuildArgs(args []string) (scopeType string, scopeID int64, force bool) {
	if len(args) == 1 && strings.EqualFold(strings.TrimSpace(args[0]), "force") {
		return "", 0, true
	}
	if len(args) == 0 {
		return "", 0, false
	}
	if len(args) < 2 {
		log.Fatalf("hermex-admin: rebuild-oab: scope-id is required with scope-type")
	}
	scopeType, scopeID = parseCLIOABScopeArgs(args[:2], "rebuild-oab")
	if len(args) > 2 {
		if !strings.EqualFold(strings.TrimSpace(args[2]), "force") {
			log.Fatalf("hermex-admin: rebuild-oab: unexpected third argument %q (want force)", args[2])
		}
		force = true
	}
	return scopeType, scopeID, force
}

func runRebuildOAB(c *cmdContext) {
	scopeType, scopeID, force := parseRebuildArgs(c.args[1:])
	svc := oab.New(c.cfg.OABDir(), c.dir, nil)
	var tenants []directory.OABTenantState
	if scopeType == "" {
		all, err := svc.RebuildAll(context.Background(), force)
		if err != nil {
			log.Fatalf("hermex-admin: rebuild-oab: %v", err)
		}
		tenants = all
	} else {
		one, err := svc.RebuildTenant(context.Background(), scopeType, scopeID, force)
		if err != nil {
			log.Fatalf("hermex-admin: rebuild-oab: %v", err)
		}
		tenants = []directory.OABTenantState{one}
	}
	printCLIJSON(cliOABStatus{
		Settings: effectiveCLIOABSettings(c),
		Tenants:  enrichCLIOABURLs(c.cfg.Hostname, tenants),
	})
}
