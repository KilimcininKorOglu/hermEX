package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var conditionalAccessCommands = []command{
	{name: "list-conditional-access", args: "", note: "list conditional access policies", minArgs: 0, maxArgs: 0, run: runListCACLI},
	{
		name:    "create-conditional-access",
		args:    "--name=<n> --scope=org|domain|group --scope-id=<id> [--priority=<n>] [--protocols=<csv>] [--allow-cidrs=<csv>] [--block-cidrs=<csv>] [--allow-countries=<csv>] [--block-countries=<csv>] [--require-2fa=true|false] [--require-passkey=true|false] [--require-oauth2=true|false] [--block-basic=true|false] [--block-basic-protocols=<csv>] [--exempt-sysadmin=true|false] [--enabled=true|false]",
		note:    "create an org-, domain-, or group-scoped conditional access policy",
		minArgs: 4, maxArgs: 17,
		run: runCreateCACLI,
	},
	{name: "show-conditional-access", args: "<id>", note: "show one conditional access policy", minArgs: 2, maxArgs: 2, run: runShowCACLI},
	{
		name:    "update-conditional-access",
		args:    "<id> --name=<n> --scope=org|domain|group --scope-id=<id> [--priority=<n>] [--protocols=<csv>] [--allow-cidrs=<csv>] [--block-cidrs=<csv>] [--allow-countries=<csv>] [--block-countries=<csv>] [--require-2fa=true|false] [--require-passkey=true|false] [--require-oauth2=true|false] [--block-basic=true|false] [--block-basic-protocols=<csv>] [--exempt-sysadmin=true|false] [--enabled=true|false]",
		note:    "replace a conditional access policy configuration",
		minArgs: 5, maxArgs: 18,
		run: runUpdateCACLI,
	},
	{name: "set-conditional-access-status", args: "<id> <true|false>", note: "enable or disable a conditional access policy", minArgs: 3, maxArgs: 3, run: runSetCAStatusCLI},
	{name: "delete-conditional-access", args: "<id>", note: "delete a conditional access policy", minArgs: 2, maxArgs: 2, run: runDeleteCACLI},
	{
		name:    "eval-conditional-access",
		args:    "--user=<email> --protocol=<p> [--method=<m>] [--ip=<ip>] [--stage=<s>]",
		note:    "dry-run conditional access policies for a login attempt",
		minArgs: 3, maxArgs: 6,
		run: runEvalCACLI,
	},
}

func init() {
	commands = append(commands, conditionalAccessCommands...)
}

func runListCACLI(c *cmdContext) {
	items, err := c.dir.ListConditionalAccessPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: list-conditional-access: %v", err)
	}
	printJSONCLI("list-conditional-access", map[string]any{"policies": items})
}

func runCreateCACLI(c *cmdContext) {
	p := directory.ConditionalAccessPolicy{Enabled: true, CreatedBy: "cli"}
	for _, arg := range c.args[1:] {
		if err := applyCAFlag(arg, &p); err != nil {
			log.Fatalf("hermex-admin: create-conditional-access: %v", err)
		}
	}
	created, err := c.dir.CreateConditionalAccessPolicy(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-conditional-access: %v", err)
	}
	printJSONCLI("create-conditional-access", created)
}

func runShowCACLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "show-conditional-access")
	p, found, err := c.dir.GetConditionalAccessPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-conditional-access: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-conditional-access: policy %d not found", id)
	}
	printJSONCLI("show-conditional-access", p)
}

func runUpdateCACLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "update-conditional-access")
	p := directory.ConditionalAccessPolicy{ID: id, Enabled: true}
	for _, arg := range c.args[2:] {
		if err := applyCAFlag(arg, &p); err != nil {
			log.Fatalf("hermex-admin: update-conditional-access: %v", err)
		}
	}
	updated, found, err := c.dir.UpdateConditionalAccessPolicy(p)
	if err != nil {
		log.Fatalf("hermex-admin: update-conditional-access: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-conditional-access: policy %d not found", id)
	}
	printJSONCLI("update-conditional-access", updated)
}

func runSetCAStatusCLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "set-conditional-access-status")
	en, err := strconv.ParseBool(strings.TrimSpace(c.args[2]))
	if err != nil {
		log.Fatalf("hermex-admin: set-conditional-access-status: %v", err)
	}
	found, err := c.dir.SetConditionalAccessPolicyEnabled(id, en)
	if err != nil {
		log.Fatalf("hermex-admin: set-conditional-access-status: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: set-conditional-access-status: policy %d not found", id)
	}
	printJSONCLI("set-conditional-access-status", map[string]any{"id": id, "enabled": en})
}

func runDeleteCACLI(c *cmdContext) {
	id := parseCLIID(c.args[1], "delete-conditional-access")
	found, err := c.dir.DeleteConditionalAccessPolicy(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-conditional-access: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: delete-conditional-access: policy %d not found", id)
	}
	printJSONCLI("delete-conditional-access", map[string]any{"id": id, "deleted": true})
}

func runEvalCACLI(c *cmdContext) {
	in := directory.ConditionalAccessInput{AuthMethod: "password"}
	for _, arg := range c.args[1:] {
		if err := applyCAEvalFlag(arg, &in); err != nil {
			log.Fatalf("hermex-admin: eval-conditional-access: %v", err)
		}
	}
	dec, err := c.dir.EvaluateConditionalAccess(in)
	if err != nil {
		log.Fatalf("hermex-admin: eval-conditional-access: %v", err)
	}
	printJSONCLI("eval-conditional-access", dec)
}

func applyCAFlag(arg string, p *directory.ConditionalAccessPolicy) error {
	if handled, err := applyCAStrFlag(arg, p); handled {
		return err
	}
	if handled, err := applyCAListFlag(arg, p); handled {
		return err
	}
	return applyCABoolFlag(arg, p)
}

func applyCAStrFlag(arg string, p *directory.ConditionalAccessPolicy) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		p.Name = strings.TrimPrefix(arg, "--name=")
		return true, nil
	case strings.HasPrefix(arg, "--scope="):
		p.ScopeType = strings.TrimPrefix(arg, "--scope=")
		return true, nil
	case strings.HasPrefix(arg, "--scope-id="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--scope-id="), 10, 64)
		p.ScopeID = n
		return true, err
	case strings.HasPrefix(arg, "--priority="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--priority="))
		p.Priority = n
		return true, err
	}
	return false, nil
}

func applyCAListFlag(arg string, p *directory.ConditionalAccessPolicy) (bool, error) {
	specs := []struct {
		prefix string
		dst    *[]string
	}{
		{"--protocols=", &p.Protocols},
		{"--allow-cidrs=", &p.AllowedCIDRs},
		{"--block-cidrs=", &p.BlockedCIDRs},
		{"--allow-countries=", &p.AllowedCountries},
		{"--block-countries=", &p.BlockedCountries},
		{"--block-basic-protocols=", &p.BlockBasicProtocols},
	}
	for _, sp := range specs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			*sp.dst = splitCLISenders(val)
			return true, nil
		}
	}
	return false, nil
}

func applyCABoolFlag(arg string, p *directory.ConditionalAccessPolicy) error {
	specs := []struct {
		prefix string
		dst    *bool
	}{
		{"--require-2fa=", &p.Require2FA},
		{"--require-passkey=", &p.RequirePasskey},
		{"--require-oauth2=", &p.RequireOAuth2},
		{"--block-basic=", &p.BlockBasicAuth},
		{"--exempt-sysadmin=", &p.ExemptSystemAdmin},
		{"--enabled=", &p.Enabled},
	}
	for _, sp := range specs {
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

func applyCAEvalFlag(arg string, in *directory.ConditionalAccessInput) error {
	specs := []struct {
		prefix string
		dst    *string
	}{
		{"--user=", &in.User},
		{"--protocol=", &in.Protocol},
		{"--method=", &in.AuthMethod},
		{"--ip=", &in.ClientIP},
		{"--stage=", &in.Stage},
	}
	for _, sp := range specs {
		if val, ok := strings.CutPrefix(arg, sp.prefix); ok {
			*sp.dst = val
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}
