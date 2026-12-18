package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var scimCommands = []command{
	{
		name:    "create-scim-token",
		args:    "<name> --scope=system|org|domain [--scope-id=ID] [--domain=NAME] [--default-domain=NAME] [--delete-mode=suspend|hard_delete] [--expires-days=N]",
		note:    "create a Bearer token for SCIM 2.0 provisioning",
		minArgs: 3,
		maxArgs: 8,
		run:     runCreateSCIMToken,
	},
	{
		name:    "list-scim-tokens",
		args:    "",
		note:    "list configured SCIM 2.0 provisioning tokens",
		minArgs: 0,
		maxArgs: 0,
		run:     runListSCIMTokens,
	},
	{
		name:    "set-scim-token-status",
		args:    "<id> <enabled|disabled>",
		note:    "enable or disable a SCIM 2.0 token without deleting it",
		minArgs: 3,
		maxArgs: 3,
		run:     runSetSCIMTokenStatus,
	},
	{
		name:    "revoke-scim-token",
		args:    "<id>",
		note:    "permanently revoke a SCIM 2.0 token by numeric ID",
		minArgs: 2,
		maxArgs: 2,
		run:     runRevokeSCIMToken,
	},
}

func init() {
	commands = append(commands, scimCommands...)
}

type scimCreateOpts struct {
	name          string
	scopeType     string
	scopeID       int64
	domainName    string
	defaultDomain string
	deleteMode    string
	expiresDays   int
}

func parseCreateSCIMTokenArgs(args []string) (scimCreateOpts, error) {
	opts := scimCreateOpts{name: args[0], deleteMode: directory.SCIMDeleteModeSuspend}
	for _, a := range args[1:] {
		if err := applySCIMCreateFlag(&opts, a); err != nil {
			return opts, err
		}
	}
	if !directory.ValidSCIMScope(opts.scopeType) {
		return opts, fmt.Errorf("--scope must be system, org, or domain")
	}
	if !directory.ValidSCIMDeleteMode(opts.deleteMode) {
		return opts, fmt.Errorf("--delete-mode must be suspend or hard_delete")
	}
	return opts, nil
}

func applySCIMCreateFlag(opts *scimCreateOpts, arg string) error {
	if handled, err := applySCIMScopeFlag(opts, arg); handled {
		return err
	}
	return applySCIMPolicyFlag(opts, arg)
}

func applySCIMScopeFlag(opts *scimCreateOpts, arg string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--scope="):
		opts.scopeType = strings.ToLower(strings.TrimPrefix(arg, "--scope="))
		return true, nil
	case strings.HasPrefix(arg, "--scope-id="):
		n, err := strconv.ParseInt(strings.TrimPrefix(arg, "--scope-id="), 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid --scope-id %q", arg)
		}
		opts.scopeID = n
		return true, nil
	case strings.HasPrefix(arg, "--domain="):
		opts.domainName = strings.TrimPrefix(arg, "--domain=")
		return true, nil
	case strings.HasPrefix(arg, "--default-domain="):
		opts.defaultDomain = strings.TrimPrefix(arg, "--default-domain=")
		return true, nil
	default:
		return false, nil
	}
}

func applySCIMPolicyFlag(opts *scimCreateOpts, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--delete-mode="):
		opts.deleteMode = strings.ToLower(strings.TrimPrefix(arg, "--delete-mode="))
		return nil
	case strings.HasPrefix(arg, "--expires-days="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--expires-days="))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid --expires-days %q", arg)
		}
		opts.expiresDays = n
		return nil
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
}

func resolveSCIMDomainArg(dir *directory.SQLDirectory, name string) (int64, error) {
	id, ok, err := dir.DomainID(strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("domain %q not found", name)
	}
	return id, nil
}

func runCreateSCIMToken(c *cmdContext) {
	opts, err := parseCreateSCIMTokenArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-scim-token: %v", err)
	}
	if opts.scopeType == directory.SCIMScopeDomain && opts.scopeID == 0 && opts.domainName != "" {
		id, rErr := resolveSCIMDomainArg(c.dir, opts.domainName)
		if rErr != nil {
			log.Fatalf("hermex-admin: create-scim-token: %v", rErr)
		}
		opts.scopeID = id
	}
	var defDomID int64
	if opts.defaultDomain != "" {
		id, rErr := resolveSCIMDomainArg(c.dir, opts.defaultDomain)
		if rErr != nil {
			log.Fatalf("hermex-admin: create-scim-token: %v", rErr)
		}
		defDomID = id
	}
	var exp int64
	if opts.expiresDays > 0 {
		exp = time.Now().Add(time.Duration(opts.expiresDays) * 24 * time.Hour).Unix()
	}
	raw, info, cErr := c.dir.CreateSCIMToken(directory.SCIMTokenCreateInput{
		Name:            opts.name,
		ScopeType:       opts.scopeType,
		ScopeID:         opts.scopeID,
		DefaultDomainID: defDomID,
		DeleteMode:      opts.deleteMode,
		CreatedBy:       "cli",
		ExpiresAt:       exp,
	})
	if cErr != nil {
		log.Fatalf("hermex-admin: create-scim-token: %v", cErr)
	}
	outf("ID:          %d\n", info.ID)
	outf("Name:        %s\n", info.Name)
	outf("Scope:       %s:%d\n", info.ScopeType, info.ScopeID)
	outf("DeleteMode:  %s\n", info.DeleteMode)
	outf("Token:       %s\n", raw)
}

func runListSCIMTokens(c *cmdContext) {
	items, err := c.dir.ListSCIMTokens()
	if err != nil {
		log.Fatalf("hermex-admin: list-scim-tokens: %v", err)
	}
	outf("%-6s %-16s %-12s %-18s %-12s %-8s %s\n", "ID", "PREFIX", "SCOPE", "DEFAULT_DOMAIN", "DELETE_MODE", "ENABLED", "NAME")
	for idx := range items {
		it := items[idx]
		outf("%-6d %-16s %-12s %-18s %-12s %-8t %s\n",
			it.ID, it.Prefix, fmt.Sprintf("%s:%d", it.ScopeType, it.ScopeID),
			it.DefaultDomainName, it.DeleteMode, it.Enabled, it.Name)
	}
}

func parseSCIMTokenStatus(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "enabled", "enable", "true", "1":
		return true, nil
	case "disabled", "disable", "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("status must be enabled or disabled")
	}
}

func runSetSCIMTokenStatus(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: set-scim-token-status: invalid id %q", c.args[1])
	}
	enabled, err := parseSCIMTokenStatus(c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-scim-token-status: %v", err)
	}
	ok, err := c.dir.SetSCIMTokenEnabled(id, enabled)
	if err != nil {
		log.Fatalf("hermex-admin: set-scim-token-status: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: set-scim-token-status: token %d not found", id)
	}
	outf("token %d enabled=%t\n", id, enabled)
}

func runRevokeSCIMToken(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: revoke-scim-token: invalid id %q", c.args[1])
	}
	ok, err := c.dir.DeleteSCIMToken(id)
	if err != nil {
		log.Fatalf("hermex-admin: revoke-scim-token: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: revoke-scim-token: token %d not found", id)
	}
	outf("revoked scim token %d\n", id)
}
