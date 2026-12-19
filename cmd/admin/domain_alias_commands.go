package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
)

var domainAliasCommands = []command{
	{
		name:    "list-domain-aliases",
		args:    "[target-domain]",
		note:    "list domain aliases, optionally filtered by target domain",
		minArgs: 1, maxArgs: 2,
		run: runListDomainAliases,
	},
	{
		name:    "show-domain-alias",
		args:    "<alias-domain|id>",
		note:    "show details of a domain alias",
		minArgs: 2, maxArgs: 2,
		run: runShowDomainAlias,
	},
	{
		name:    "create-domain-alias",
		args:    "<alias-domain> <target-domain> [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]",
		note:    "create a domain alias mirroring a primary domain",
		minArgs: 3, maxArgs: 7,
		run: runCreateDomainAlias,
	},
	{
		name:    "update-domain-alias",
		args:    "<alias-domain|id> [--status=active|suspended] [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]",
		note:    "update settings on a domain alias",
		minArgs: 2, maxArgs: 7,
		run: runUpdateDomainAlias,
	},
	{
		name:    "delete-domain-alias",
		args:    "<alias-domain|id>",
		note:    "delete a domain alias and its DKIM keys",
		minArgs: 2, maxArgs: 2,
		run: runDeleteDomainAlias,
	},
}

func init() {
	commands = append(commands, domainAliasCommands...)
}

type domainAliasOpts struct {
	status      *int
	allowSendAs *bool
	mtaSTS      *bool
	wkd         *bool
	dane        *bool
}

func parseDomainAliasOpts(args []string) (domainAliasOpts, error) {
	var opts domainAliasOpts
	for i := range args {
		if err := parseOneDomainAliasFlag(args[i], &opts); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func parseOneDomainAliasFlag(arg string, opts *domainAliasOpts) error {
	if val, ok := strings.CutPrefix(arg, "--status="); ok {
		st, err := parseDomainStatus(val)
		if err != nil {
			return err
		}
		opts.status = &st
		return nil
	}
	boolFlags := []struct {
		prefix string
		target **bool
	}{
		{"--allow-send-as=", &opts.allowSendAs},
		{"--mta-sts=", &opts.mtaSTS},
		{"--wkd=", &opts.wkd},
		{"--dane=", &opts.dane},
	}
	for i := range boolFlags {
		if val, ok := strings.CutPrefix(arg, boolFlags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*boolFlags[i].target = b
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func resolveDomainAlias(dir *directory.SQLDirectory, nameOrID string) (directory.DomainAlias, error) {
	if id, err := strconv.ParseInt(nameOrID, 10, 64); err == nil && id > 0 {
		a, ok, gErr := dir.GetDomainAlias(id)
		if gErr != nil {
			return directory.DomainAlias{}, gErr
		}
		if !ok {
			return directory.DomainAlias{}, fmt.Errorf("domain alias %d not found", id)
		}
		return a, nil
	}
	a, ok, gErr := dir.GetDomainAliasByName(nameOrID)
	if gErr != nil {
		return directory.DomainAlias{}, gErr
	}
	if !ok {
		return directory.DomainAlias{}, fmt.Errorf("domain alias %q not found", nameOrID)
	}
	return a, nil
}

func runListDomainAliases(c *cmdContext) {
	var (
		list []directory.DomainAlias
		err  error
	)
	if len(c.args) > 1 {
		domID, rErr := resolveDomainID(c.dir, c.args[1])
		if rErr != nil {
			log.Fatalf("hermex-admin: list-domain-aliases: %v", rErr)
		}
		list, err = c.dir.ListDomainAliasesForDomain(domID)
	} else {
		list, err = c.dir.ListDomainAliases()
	}
	if err != nil {
		log.Fatalf("hermex-admin: list-domain-aliases: %v", err)
	}
	if len(list) == 0 {
		outln("no domain aliases found")
		return
	}
	outf("%-6s %-28s %-28s %-10s %-8s %-8s %-8s %-8s\n", "ID", "ALIAS", "TARGET", "STATUS", "SEND-AS", "MTA-STS", "WKD", "DANE")
	for i := range list {
		a := list[i]
		outf("%-6d %-28s %-28s %-10s %-8t %-8t %-8t %-8t\n",
			a.ID, a.AliasDomain, a.TargetDomain, domainStatusLabel(a.Status),
			a.AllowSendAs, a.MTASTSEnabled, a.WKDEnabled, a.DANEEnabled)
	}
}

func runShowDomainAlias(c *cmdContext) {
	a, err := resolveDomainAlias(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-alias: %v", err)
	}
	outf("ID:            %d\n", a.ID)
	outf("Alias Domain:  %s\n", a.AliasDomain)
	outf("Target Domain: %s (ID %d)\n", a.TargetDomain, a.TargetDomainID)
	outf("Status:        %s\n", domainStatusLabel(a.Status))
	outf("Allow Send-As: %t\n", a.AllowSendAs)
	outf("MTA-STS:       %t\n", a.MTASTSEnabled)
	outf("WKD:           %t\n", a.WKDEnabled)
	outf("DANE:          %t\n", a.DANEEnabled)
}

func runCreateDomainAlias(c *cmdContext) {
	aliasName, targetName := c.args[1], c.args[2]
	domID, err := resolveDomainID(c.dir, targetName)
	if err != nil {
		log.Fatalf("hermex-admin: create-domain-alias: %v", err)
	}
	opts, err := parseDomainAliasOpts(c.args[3:])
	if err != nil {
		log.Fatalf("hermex-admin: create-domain-alias: %v", err)
	}
	if opts.status != nil {
		log.Fatal("hermex-admin: create-domain-alias: --status is only valid for update-domain-alias")
	}
	allowSendAs := opts.allowSendAs == nil || *opts.allowSendAs
	mtaSTS := opts.mtaSTS != nil && *opts.mtaSTS
	wkd := opts.wkd != nil && *opts.wkd
	dane := opts.dane != nil && *opts.dane
	id, err := c.dir.CreateDomainAlias(aliasName, domID, allowSendAs, mtaSTS, wkd, dane)
	if err != nil {
		log.Fatalf("hermex-admin: create-domain-alias: %v", err)
	}
	outf("domain alias %s -> %s created (ID %d)\n", aliasName, targetName, id)
}

func runUpdateDomainAlias(c *cmdContext) {
	cur, err := resolveDomainAlias(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain-alias: %v", err)
	}
	opts, err := parseDomainAliasOpts(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: update-domain-alias: %v", err)
	}
	upd := applyDomainAliasUpdateOpts(cur, opts)
	if _, err := c.dir.UpdateDomainAlias(cur.ID, upd); err != nil {
		log.Fatalf("hermex-admin: update-domain-alias: %v", err)
	}
	outf("domain alias %s (ID %d) updated\n", cur.AliasDomain, cur.ID)
}

func applyDomainAliasUpdateOpts(cur directory.DomainAlias, opts domainAliasOpts) directory.DomainAliasUpdate {
	upd := directory.DomainAliasUpdate{
		Status:        cur.Status,
		AllowSendAs:   cur.AllowSendAs,
		MTASTSEnabled: cur.MTASTSEnabled,
		WKDEnabled:    cur.WKDEnabled,
		DANEEnabled:   cur.DANEEnabled,
	}
	if opts.status != nil {
		upd.Status = *opts.status
	}
	if opts.allowSendAs != nil {
		upd.AllowSendAs = *opts.allowSendAs
	}
	if opts.mtaSTS != nil {
		upd.MTASTSEnabled = *opts.mtaSTS
	}
	if opts.wkd != nil {
		upd.WKDEnabled = *opts.wkd
	}
	if opts.dane != nil {
		upd.DANEEnabled = *opts.dane
	}
	return upd
}

func runDeleteDomainAlias(c *cmdContext) {
	cur, err := resolveDomainAlias(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain-alias: %v", err)
	}
	removed, err := c.dir.DeleteDomainAlias(cur.ID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-domain-alias: %v", err)
	}
	if !removed {
		log.Fatalf("hermex-admin: delete-domain-alias: domain alias %q not found", c.args[1])
	}
	outf("domain alias %s deleted\n", cur.AliasDomain)
}
