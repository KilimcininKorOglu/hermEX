package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
)

var dnsSyncCommands = []command{
	{
		name:    "show-dns-sync-settings",
		note:    "show global managed DNS synchronization scheduler settings",
		minArgs: 0, maxArgs: 0,
		run: runShowDNSSyncSettings,
	},
	{
		name:    "set-dns-sync-settings",
		args:    "[--enabled=true|false] [--interval-min=N] [--default-ttl=N] [--retention-days=N]",
		note:    "update global managed DNS sync scheduler settings",
		minArgs: 1, maxArgs: 5,
		run: runSetDNSSyncSettings,
	},
	{
		name:    "list-dns-sync-policies",
		note:    "list managed DNS sync policies and drift states for all domains",
		minArgs: 0, maxArgs: 0,
		run: runListDNSSyncPolicies,
	},
	{
		name:    "show-domain-dns-sync",
		args:    "<domain>",
		note:    "show one domain's managed DNS sync policy and recent runs",
		minArgs: 2, maxArgs: 2,
		run: runShowDomainDNSSync,
	},
	{
		name:    "set-domain-dns-sync",
		args:    "<domain> [--mode=disabled|detect_only|auto_repair] [--provider-id=N|--clear-provider] [--zone=Z] [--groups=csv] [--ttl=N] [--interval-min=N]",
		note:    "configure managed DNS sync policy for a domain",
		minArgs: 2, maxArgs: 8,
		run: runSetDomainDNSSync,
	},
	{
		name:    "plan-domain-dns-sync",
		args:    "<domain>",
		note:    "run a dry-run DNS drift diff plan for a domain",
		minArgs: 2, maxArgs: 2,
		run: func(c *cmdContext) { runExecuteDomainDNSSyncCLI(c, true) },
	},
	{
		name:    "apply-domain-dns-sync",
		args:    "<domain>",
		note:    "synchronize drifted prescribed DNS records for a domain",
		minArgs: 2, maxArgs: 2,
		run: func(c *cmdContext) { runExecuteDomainDNSSyncCLI(c, false) },
	},
	{
		name:    "run-dns-sync-sweep",
		note:    "run an immediate drift check/repair sweep across all enabled domains",
		minArgs: 0, maxArgs: 0,
		run: runDNSSyncSweepCLI,
	},
	{
		name:    "list-dns-sync-runs",
		args:    "[--domain=D] [--status=S] [--limit=N]",
		note:    "list managed DNS sync run history rows",
		minArgs: 1, maxArgs: 4,
		run: runListDNSSyncRunsCLI,
	},
	{
		name:    "show-dns-sync-run",
		args:    "<id>",
		note:    "show one managed DNS sync run including record diffs",
		minArgs: 2, maxArgs: 2,
		run: runShowDNSSyncRunCLI,
	},
}

func init() {
	commands = append(commands, dnsSyncCommands...)
}

func writeDNSSyncJSON(cmd string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	outln(string(raw))
}

func newDNSSyncAdminServer(c *cmdContext) *admin.Server {
	secret := c.cfg.AdminSecret
	if secret == "" {
		secret = "cli-internal-dns-sync"
	}
	srv := admin.NewServer(c.dir, c.cfg, []byte(secret))
	srv.SetNodeID(c.cfg.NodeIDValue())
	return srv
}

func runShowDNSSyncSettings(c *cmdContext) {
	st, _, err := c.dir.GetDNSSyncSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-dns-sync-settings: %v", err)
	}
	writeDNSSyncJSON("show-dns-sync-settings", st)
}

func runSetDNSSyncSettings(c *cmdContext) {
	cur, _, err := c.dir.GetDNSSyncSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-dns-sync-settings: %v", err)
	}
	next, err := parseDNSSyncSettingsFlags(c.args[1:], cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-dns-sync-settings: %v", err)
	}
	if err := c.dir.SetDNSSyncSettings(next); err != nil {
		log.Fatalf("hermex-admin: set-dns-sync-settings: %v", err)
	}
	updated, _, gErr := c.dir.GetDNSSyncSettings()
	if gErr != nil {
		log.Fatalf("hermex-admin: set-dns-sync-settings: read back: %v", gErr)
	}
	writeDNSSyncJSON("set-dns-sync-settings", updated)
}

func parseDNSSyncSettingsFlags(args []string, cur directory.DNSSyncSettings) (directory.DNSSyncSettings, error) {
	fs := flag.NewFlagSet("set-dns-sync-settings", flag.ContinueOnError)
	enabled := fs.Bool("enabled", cur.Enabled, "enable scheduled DNS sync")
	interval := fs.Int("interval-min", cur.CheckIntervalMinutes, "default check interval minutes")
	ttl := fs.Int("default-ttl", cur.DefaultTTLSeconds, "default TTL seconds")
	retention := fs.Int("retention-days", cur.RunRetentionDays, "run retention days")
	if err := fs.Parse(args); err != nil {
		return cur, err
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "enabled":
			cur.Enabled = *enabled
		case "interval-min":
			cur.CheckIntervalMinutes = *interval
		case "default-ttl":
			cur.DefaultTTLSeconds = *ttl
		case "retention-days":
			cur.RunRetentionDays = *retention
		}
	})
	return cur, nil
}

func runListDNSSyncPolicies(c *cmdContext) {
	rows, err := c.dir.ListDomainDNSSyncPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: list-dns-sync-policies: %v", err)
	}
	writeDNSSyncJSON("list-dns-sync-policies", rows)
}

func runShowDomainDNSSync(c *cmdContext) {
	dd, err := lookupDomainByName(c.dir, strings.ToLower(strings.TrimSpace(c.args[1])))
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dns-sync: %v", err)
	}
	pol, _, err := c.dir.GetDomainDNSSyncPolicy(dd.ID)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dns-sync: %v", err)
	}
	runs, err := c.dir.ListDNSSyncRuns(directory.DNSSyncRunFilter{DomainID: dd.ID, Limit: 20})
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dns-sync: %v", err)
	}
	writeDNSSyncJSON("show-domain-dns-sync", map[string]any{"policy": pol, "runs": runs})
}

func runSetDomainDNSSync(c *cmdContext) {
	dd, err := lookupDomainByName(c.dir, strings.ToLower(strings.TrimSpace(c.args[1])))
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dns-sync: %v", err)
	}
	cur, _, err := c.dir.GetDomainDNSSyncPolicy(dd.ID)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dns-sync: %v", err)
	}
	next, err := parseDomainDNSSyncFlags(c.args[2:], cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dns-sync: %v", err)
	}
	if _, err := c.dir.SetDomainDNSSyncPolicy(next); err != nil {
		log.Fatalf("hermex-admin: set-domain-dns-sync: %v", err)
	}
	updated, _, gErr := c.dir.GetDomainDNSSyncPolicy(dd.ID)
	if gErr != nil {
		log.Fatalf("hermex-admin: set-domain-dns-sync: read back: %v", gErr)
	}
	writeDNSSyncJSON("set-domain-dns-sync", updated)
}

func parseDomainDNSSyncFlags(args []string, cur directory.DomainDNSSyncPolicy) (directory.DomainDNSSyncPolicy, error) {
	fs := flag.NewFlagSet("set-domain-dns-sync", flag.ContinueOnError)
	mode := fs.String("mode", cur.Mode, "sync mode: disabled|detect_only|auto_repair")
	provID := fs.Int64("provider-id", 0, "provider id")
	clearProv := fs.Bool("clear-provider", false, "clear explicit provider binding")
	zone := fs.String("zone", cur.ZoneName, "zone override")
	groups := fs.String("groups", "", "comma-separated record groups")
	ttl := fs.Int("ttl", cur.TTLSeconds, "TTL override seconds (0=global)")
	interval := fs.Int("interval-min", cur.CheckIntervalMinutes, "interval override minutes (0=global)")
	if err := fs.Parse(args); err != nil {
		return cur, err
	}
	applyDomainDNSSyncFlagSet(fs, &cur, *mode, *provID, *clearProv, *zone, *groups, *ttl, *interval)
	return cur, nil
}

func applyDomainDNSSyncFlagSet(fs *flag.FlagSet, cur *directory.DomainDNSSyncPolicy, mode string, provID int64, clearProv bool, zone, groups string, ttl, interval int) {
	fs.Visit(func(f *flag.Flag) {
		applyOneDomainDNSSyncFlag(f.Name, cur, mode, provID, clearProv, zone, groups, ttl, interval)
	})
}

func applyOneDomainDNSSyncFlag(name string, cur *directory.DomainDNSSyncPolicy, mode string, provID int64, clearProv bool, zone, groups string, ttl, interval int) {
	switch name {
	case "mode":
		cur.Mode = strings.TrimSpace(mode)
	case "provider-id":
		if provID > 0 {
			v := provID
			cur.ProviderID = &v
		}
	case "clear-provider":
		if clearProv {
			cur.ProviderID = nil
		}
	case "zone":
		cur.ZoneName = strings.TrimSpace(zone)
	case "groups":
		cur.RecordGroups = splitTrimCSV(groups)
	case "ttl":
		cur.TTLSeconds = ttl
	case "interval-min":
		cur.CheckIntervalMinutes = interval
	}
}

func runExecuteDomainDNSSyncCLI(c *cmdContext, dryRun bool) {
	dd, err := lookupDomainByName(c.dir, strings.ToLower(strings.TrimSpace(c.args[1])))
	if err != nil {
		log.Fatalf("hermex-admin: dns-sync: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	plan, runID, execErr := srv.ExecuteDomainDNSSync(ctx, dd.ID, dryRun, directory.DNSSyncTriggerManual, "cli")
	writeDNSSyncJSON("dns-sync", map[string]any{"run_id": runID, "plan": plan})
	if execErr != nil {
		log.Fatalf("hermex-admin: dns-sync failed: %v", execErr)
	}
}

func runDNSSyncSweepCLI(c *cmdContext) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	results, err := srv.RunDNSSyncSweep(ctx, directory.DNSSyncTriggerSweep, false, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: run-dns-sync-sweep: %v", err)
	}
	writeDNSSyncJSON("run-dns-sync-sweep", map[string]any{"results": results})
}

func runListDNSSyncRunsCLI(c *cmdContext) {
	fs := flag.NewFlagSet("list-dns-sync-runs", flag.ContinueOnError)
	dom := fs.String("domain", "", "filter by domain")
	status := fs.String("status", "", "filter by status")
	limit := fs.Int("limit", 50, "max rows")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-dns-sync-runs: %v", err)
	}
	flt := directory.DNSSyncRunFilter{Status: strings.TrimSpace(*status), Limit: *limit}
	if strings.TrimSpace(*dom) != "" {
		dd, err := lookupDomainByName(c.dir, strings.ToLower(strings.TrimSpace(*dom)))
		if err != nil {
			log.Fatalf("hermex-admin: list-dns-sync-runs: %v", err)
		}
		flt.DomainID = dd.ID
	}
	rows, err := c.dir.ListDNSSyncRuns(flt)
	if err != nil {
		log.Fatalf("hermex-admin: list-dns-sync-runs: %v", err)
	}
	writeDNSSyncJSON("list-dns-sync-runs", rows)
}

func runShowDNSSyncRunCLI(c *cmdContext) {
	id, err := strconv.ParseInt(strings.TrimSpace(c.args[1]), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: show-dns-sync-run: invalid id %q", c.args[1])
	}
	run, found, err := c.dir.GetDNSSyncRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-dns-sync-run: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-dns-sync-run: %s", fmt.Errorf("run %d not found", id))
	}
	writeDNSSyncJSON("show-dns-sync-run", run)
}
