package main

import (
	"fmt"
	"log"
	"strings"

	"hermex/internal/directory"
)

var sieveExtListCommands = []command{
	{
		name:    "list-sieve-ext-lists",
		args:    "[--domain=DOMAIN]",
		note:    "list system-wide or per-domain RFC 6134 Sieve external lists",
		minArgs: 1, maxArgs: 2,
		run: runListSieveExtLists,
	},
	{
		name:    "get-sieve-ext-list",
		args:    "--name=NAME [--domain=DOMAIN]",
		note:    "show one RFC 6134 Sieve external list with all members",
		minArgs: 2, maxArgs: 3,
		run: runGetSieveExtList,
	},
	{
		name:    "set-sieve-ext-list",
		args:    "--name=NAME [--domain=DOMAIN] [--description=TEXT] [--enabled=on|off] [--members=a,b]",
		note:    "create or update an RFC 6134 Sieve external list",
		minArgs: 2, maxArgs: 6,
		run: runSetSieveExtList,
	},
	{
		name:    "set-sieve-ext-list-members",
		args:    "--name=NAME --members=a,b [--domain=DOMAIN]",
		note:    "atomically replace members of an RFC 6134 Sieve external list",
		minArgs: 3, maxArgs: 4,
		run: runSetSieveExtListMembers,
	},
	{
		name:    "delete-sieve-ext-list",
		args:    "--name=NAME [--domain=DOMAIN]",
		note:    "delete a system-wide or per-domain RFC 6134 Sieve external list",
		minArgs: 2, maxArgs: 3,
		run: runDeleteSieveExtList,
	},
}

func init() {
	commands = append(commands, sieveExtListCommands...)
}

type sieveExtListCLIOpts struct {
	name       string
	domain     string
	desc       string
	enabled    bool
	hasEnabled bool
	members    []string
	hasMembers bool
}

func parseSieveExtListCLIOpts(args []string) (sieveExtListCLIOpts, error) {
	opts := sieveExtListCLIOpts{enabled: true}
	for _, arg := range args {
		if err := applySieveExtListCLIOption(&opts, arg); err != nil {
			return opts, err
		}
	}
	if strings.TrimSpace(opts.name) == "" {
		return opts, fmt.Errorf("--name is required")
	}
	return opts, nil
}

func applySieveExtListCLIOption(opts *sieveExtListCLIOpts, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	switch k {
	case "--name":
		opts.name = strings.TrimSpace(v)
	case "--domain":
		opts.domain = strings.TrimSpace(v)
	case "--description":
		opts.desc = strings.TrimSpace(v)
	case "--enabled":
		b, err := parseOnOffBool(v)
		if err != nil {
			return err
		}
		opts.enabled = b
		opts.hasEnabled = true
	case "--members":
		opts.members = splitExtListCLIMembers(v)
		opts.hasMembers = true
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func splitExtListCLIMembers(raw string) []string {
	var out []string
	for tok := range strings.SplitSeq(raw, ",") {
		if v := strings.TrimSpace(tok); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func runListSieveExtLists(c *cmdContext) {
	domain := ""
	for _, arg := range c.args[1:] {
		v, ok := strings.CutPrefix(arg, "--domain=")
		if !ok {
			log.Fatalf("hermex-admin: list-sieve-ext-lists: unknown option %q", arg)
		}
		domain = strings.TrimSpace(v)
	}
	items, err := c.dir.ListSieveExtLists(resolveOptionalGlobalDomainCLI(c, domain))
	if err != nil {
		log.Fatalf("hermex-admin: list-sieve-ext-lists: %v", err)
	}
	if items == nil {
		items = []directory.SieveExtList{}
	}
	printJSONCLI("list-sieve-ext-lists", items)
}

func runGetSieveExtList(c *cmdContext) {
	opts, err := parseSieveExtListCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: get-sieve-ext-list: %v", err)
	}
	domID := int64(0)
	if opt := resolveOptionalGlobalDomainCLI(c, opts.domain); opt != nil {
		domID = *opt
	}
	item, found, err := c.dir.GetSieveExtList(domID, opts.name)
	if err != nil {
		log.Fatalf("hermex-admin: get-sieve-ext-list: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: get-sieve-ext-list: list not found")
	}
	printJSONCLI("get-sieve-ext-list", item)
}

func runSetSieveExtList(c *cmdContext) {
	opts, err := parseSieveExtListCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-ext-list: %v", err)
	}
	domID := int64(0)
	if opt := resolveOptionalGlobalDomainCLI(c, opts.domain); opt != nil {
		domID = *opt
	}
	enabled := true
	if opts.hasEnabled {
		enabled = opts.enabled
	}
	saved, err := c.dir.UpsertSieveExtList(domID, opts.name, opts.desc, enabled)
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-ext-list: %v", err)
	}
	if opts.hasMembers {
		count, merr := c.dir.SetSieveExtListMembers(domID, saved.Name, opts.members)
		if merr != nil {
			log.Fatalf("hermex-admin: set-sieve-ext-list: %v", merr)
		}
		saved.MemberCount = count
		saved.Members = opts.members
	}
	printJSONCLI("set-sieve-ext-list", saved)
}

func runSetSieveExtListMembers(c *cmdContext) {
	opts, err := parseSieveExtListCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-ext-list-members: %v", err)
	}
	if !opts.hasMembers {
		log.Fatalf("hermex-admin: set-sieve-ext-list-members: --members is required")
	}
	domID := int64(0)
	if opt := resolveOptionalGlobalDomainCLI(c, opts.domain); opt != nil {
		domID = *opt
	}
	count, err := c.dir.SetSieveExtListMembers(domID, opts.name, opts.members)
	if err != nil {
		log.Fatalf("hermex-admin: set-sieve-ext-list-members: %v", err)
	}
	outf("updated %s (domain_id=%d): %d members\n", strings.ToLower(opts.name), domID, count)
}

func runDeleteSieveExtList(c *cmdContext) {
	opts, err := parseSieveExtListCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: delete-sieve-ext-list: %v", err)
	}
	domID := int64(0)
	if opt := resolveOptionalGlobalDomainCLI(c, opts.domain); opt != nil {
		domID = *opt
	}
	deleted, err := c.dir.DeleteSieveExtList(domID, opts.name)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sieve-ext-list: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-sieve-ext-list: list not found")
	}
	outf("deleted sieve external list %s (domain_id=%d)\n", strings.ToLower(opts.name), domID)
}
