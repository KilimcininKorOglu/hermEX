package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var orgCommands = []command{
	{
		name:    "list-orgs",
		note:    "list multi-tenant organizations with domain counts",
		minArgs: 0, maxArgs: 0,
		run: runListOrgs,
	},
	{
		name:    "create-org",
		args:    "<name> [description]",
		note:    "create a new organization",
		minArgs: 2, maxArgs: 3,
		run: runCreateOrg,
	},
	{
		name:    "update-org",
		args:    "<org-id> [--name=] [--desc=]",
		note:    "update organization name or description",
		minArgs: 2, maxArgs: 4,
		run: runUpdateOrg,
	},
	{
		name:    "delete-org",
		args:    "<org-id>",
		note:    "delete an organization and detach its domains",
		minArgs: 2, maxArgs: 2,
		run: runDeleteOrg,
	},
	{
		name:    "attach-org-domain",
		args:    "<org-id> <domain>",
		note:    "assign a domain to an organization",
		minArgs: 3, maxArgs: 3,
		run: runAttachOrgDomain,
	},
	{
		name:    "detach-org-domain",
		args:    "<domain>",
		note:    "detach a domain from its organization (set org_id to 0)",
		minArgs: 2, maxArgs: 2,
		run: runDetachOrgDomain,
	},
	{
		name:    "show-org-quotas",
		args:    "<org-id>",
		note:    "show configured seat/resource quotas and live usage for an organization",
		minArgs: 2, maxArgs: 2,
		run: runShowOrgQuotas,
	},
	{
		name:    "set-org-quotas",
		args:    "<org-id> [--max-users=N] [--max-domains=N] [--max-shared=N] [--max-mlists=N] [--max-storage-mb=N] [--max-daily-sends=N]",
		note:    "update organization quotas (0 = unlimited)",
		minArgs: 2, maxArgs: 8,
		run: runSetOrgQuotas,
	},
}

func init() {
	commands = append(commands, orgCommands...)
}

func runListOrgs(c *cmdContext) {
	orgs, err := c.dir.ListOrgs()
	if err != nil {
		log.Fatalf("hermex-admin: list-orgs: %v", err)
	}
	if len(orgs) == 0 {
		outln("no organizations defined")
		return
	}
	outf("%-8s %-25s %-10s %-12s %s\n", "ID", "NAME", "DOMAINS", "EGRESS-POOL", "DESCRIPTION")
	for idx := range orgs {
		org := orgs[idx]
		egress := orgEgressLabel(c.dir, org.ID)
		outf("%-8d %-25s %-10d %-12s %s\n", org.ID, org.Name, org.DomainCount, egress, org.Description)
	}
}

func orgEgressLabel(dir *directory.SQLDirectory, orgID int64) string {
	poolID, assigned, err := dir.GetEgressPoolAssignment(directory.EgressScopeOrg, orgID)
	if err != nil || !assigned || poolID <= 0 {
		return "-"
	}
	return strconv.FormatInt(poolID, 10)
}

func runCreateOrg(c *cmdContext) {
	name := strings.TrimSpace(c.args[1])
	desc := ""
	if len(c.args) > 2 {
		desc = strings.TrimSpace(c.args[2])
	}
	id, err := c.dir.CreateOrg(name, desc)
	if err != nil {
		log.Fatalf("hermex-admin: create-org: %v", err)
	}
	outf("organization %q created with id %d\n", name, id)
}

func runDeleteOrg(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-org: invalid org-id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteOrg(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-org: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-org: organization %d not found", id)
	}
	outf("organization %d deleted (domains detached)\n", id)
}

func runAttachOrgDomain(c *cmdContext) {
	orgID, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || orgID <= 0 {
		log.Fatalf("hermex-admin: attach-org-domain: invalid org-id %q", c.args[1])
	}
	domainID, err := resolveDomainID(c.dir, c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: attach-org-domain: resolve domain: %v", err)
	}
	attached, err := c.dir.AssignDomainToOrg(domainID, orgID)
	if err != nil {
		log.Fatalf("hermex-admin: attach-org-domain: %v", err)
	}
	if !attached {
		log.Fatalf("hermex-admin: attach-org-domain: domain %d not found", domainID)
	}
	outf("domain %s attached to organization %d\n", c.args[2], orgID)
}

func runDetachOrgDomain(c *cmdContext) {
	domainID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: detach-org-domain: resolve domain: %v", err)
	}
	detached, err := c.dir.AssignDomainToOrg(domainID, 0)
	if err != nil {
		log.Fatalf("hermex-admin: detach-org-domain: %v", err)
	}
	if !detached {
		log.Fatalf("hermex-admin: detach-org-domain: domain %d not found", domainID)
	}
	outf("domain %s detached from its organization\n", c.args[1])
}

func parseOrgUpdateFlags(args []string, name, desc *string) {
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--name="):
			*name = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "--desc="):
			*desc = strings.TrimPrefix(a, "--desc=")
		default:
			log.Fatalf("hermex-admin: update-org: unknown option %q", a)
		}
	}
}

func runUpdateOrg(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: update-org: at least one option is required")
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-org: invalid org-id %q", c.args[1])
	}
	org, found, err := c.dir.GetOrg(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-org: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-org: organization %d not found", id)
	}
	name, desc := org.Name, org.Description
	parseOrgUpdateFlags(c.args[2:], &name, &desc)
	updated, err := c.dir.UpdateOrg(id, name, desc)
	if err != nil {
		log.Fatalf("hermex-admin: update-org: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-org: organization %d not found", id)
	}
	outf("organization %d updated\n", id)
}

func runShowOrgQuotas(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: show-org-quotas: invalid org-id %q", c.args[1])
	}
	st, found, err := c.dir.GetOrgQuotaStatus(id, time.Now().UTC())
	if err != nil {
		log.Fatalf("hermex-admin: show-org-quotas: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-org-quotas: organization %d not found", id)
	}
	outf("org %d quotas (0 = unlimited):\n", id)
	outf("  users:            %d / %d\n", st.Usage.Users, st.Quotas.MaxUsers)
	outf("  domains:          %d / %d\n", st.Usage.Domains, st.Quotas.MaxDomains)
	outf("  shared_mailboxes: %d / %d\n", st.Usage.SharedMailboxes, st.Quotas.MaxSharedMailboxes)
	outf("  mlists:           %d / %d\n", st.Usage.MLists, st.Quotas.MaxMLists)
	outf("  storage_mb:       %d alloc / %d snap / %d limit\n", st.Usage.AllocatedStorageKB/1024, st.Usage.SnapshotUsedBytes/(1024*1024), st.Quotas.MaxStorageMB)
	outf("  daily_sends_utc:  %d / %d\n", st.Usage.DailySendsUTC, st.Quotas.MaxDailySends)
}

func runSetOrgQuotas(c *cmdContext) {
	if len(c.args) == 2 {
		runShowOrgQuotas(c)
		return
	}
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: set-org-quotas: invalid org-id %q", c.args[1])
	}
	q, found, err := c.dir.GetOrgQuotas(id)
	if err != nil {
		log.Fatalf("hermex-admin: set-org-quotas: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: set-org-quotas: organization %d not found", id)
	}
	if err := parseOrgQuotaFlags(c.args[2:], &q); err != nil {
		log.Fatalf("hermex-admin: set-org-quotas: %v", err)
	}
	updated, err := c.dir.SetOrgQuotas(id, q)
	if err != nil {
		log.Fatalf("hermex-admin: set-org-quotas: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: set-org-quotas: organization %d not found", id)
	}
	outf("organization %d quotas updated\n", id)
}

func parseOrgQuotaFlags(args []string, q *directory.OrgQuotas) error {
	for _, a := range args {
		if err := applyOneOrgQuotaFlag(a, q); err != nil {
			return err
		}
	}
	return nil
}

func applyOneOrgQuotaFlag(arg string, q *directory.OrgQuotas) error {
	fields := []struct {
		prefix string
		target *int64
	}{
		{"--max-users=", &q.MaxUsers},
		{"--max-domains=", &q.MaxDomains},
		{"--max-shared=", &q.MaxSharedMailboxes},
		{"--max-mlists=", &q.MaxMLists},
		{"--max-storage-mb=", &q.MaxStorageMB},
		{"--max-daily-sends=", &q.MaxDailySends},
	}
	for _, f := range fields {
		if val, ok := strings.CutPrefix(arg, f.prefix); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
			if err != nil || n < 0 {
				return fmt.Errorf("invalid quota value %q for %s", val, strings.TrimSuffix(f.prefix, "="))
			}
			*f.target = n
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}
