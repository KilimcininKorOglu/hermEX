package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
)

var dnsblCommands = []command{
	{name: "show-dnsbl-settings", args: "", note: "show DNSBL/RBL reputation monitor settings", minArgs: 0, maxArgs: 0, run: runShowDNSBLSettings},
	{name: "set-dnsbl-settings", args: "[--enabled=bool] [--interval=MIN] [--timeout=SEC] [--verify-rfc5782=bool] [--include-server-ips=bool] [--extra-ips=a,b] [--auto-pause=bool] [--min-hits=N] [--prevent-last-ip=bool] [--auto-resume=bool] [--notify-delist=bool] [--alert-targets=1,2] [--retention-days=N]", note: "update DNSBL/RBL reputation monitor settings", minArgs: 1, maxArgs: 14, run: runSetDNSBLSettings},
	{name: "list-dnsbl-providers", args: "", note: "list configured DNSBL/RBL provider zones", minArgs: 0, maxArgs: 0, run: runListDNSBLProviders},
	{name: "create-dnsbl-provider", args: "<zone> <name> [--url=URL] [--weight=N] [--ipv6=bool] [--enabled=bool] [--expected-codes=127.0.0.2,...] [--query-key=KEY]", note: "add a DNSBL/RBL provider zone", minArgs: 3, maxArgs: 9, run: runCreateDNSBLProvider},
	{name: "update-dnsbl-provider", args: "<id> [--zone=Z] [--name=N] [--url=URL] [--weight=N] [--ipv6=bool] [--enabled=bool] [--expected-codes=127.0.0.2,...] [--query-key=KEY] [--clear-query-key]", note: "update a DNSBL/RBL provider zone", minArgs: 2, maxArgs: 11, run: runUpdateDNSBLProvider},
	{name: "delete-dnsbl-provider", args: "<id>", note: "delete a DNSBL/RBL provider zone", minArgs: 2, maxArgs: 2, run: runDeleteDNSBLProvider},
	{name: "list-dnsbl-status", args: "", note: "list monitored IP DNSBL reputation status and stats", minArgs: 0, maxArgs: 0, run: runListDNSBLStatus},
	{name: "run-dnsbl-sweep", args: "[--ip=ADDR] [--auto-pause=bool]", note: "run an immediate DNSBL reputation scan", minArgs: 1, maxArgs: 3, run: runCLIRescanDNSBL},
	{name: "list-dnsbl-runs", args: "[--limit=N]", note: "list recent DNSBL scan run summaries", minArgs: 1, maxArgs: 2, run: runListDNSBLRuns},
	{name: "show-dnsbl-run", args: "<id>", note: "show full details for one DNSBL scan run", minArgs: 2, maxArgs: 2, run: runShowDNSBLRun},
}

func init() {
	commands = append(commands, dnsblCommands...)
}

func runShowDNSBLSettings(c *cmdContext) {
	cfg, err := c.dir.GetDNSBLMonitorSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-dnsbl-settings: %v", err)
	}
	printCLIJSON(cfg)
}

func runSetDNSBLSettings(c *cmdContext) {
	cfg, err := c.dir.GetDNSBLMonitorSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-dnsbl-settings: %v", err)
	}
	if err := applyDNSBLSettingsFlags(&cfg, c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: set-dnsbl-settings: %v", err)
	}
	if err := c.dir.SetDNSBLMonitorSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-dnsbl-settings: %v", err)
	}
	saved, err := c.dir.GetDNSBLMonitorSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-dnsbl-settings: %v", err)
	}
	printCLIJSON(saved)
}

func runListDNSBLProviders(c *cmdContext) {
	list, err := c.dir.ListDNSBLProviders()
	if err != nil {
		log.Fatalf("hermex-admin: list-dnsbl-providers: %v", err)
	}
	printCLIJSON(list)
}

func runCreateDNSBLProvider(c *cmdContext) {
	p := directory.DNSBLProvider{
		Zone:          c.args[1],
		Name:          c.args[2],
		Enabled:       true,
		Weight:        100,
		IPv6Supported: true,
	}
	if err := applyDNSBLProviderFlags(&p, c.args[3:]); err != nil {
		log.Fatalf("hermex-admin: create-dnsbl-provider: %v", err)
	}
	id, err := c.dir.CreateDNSBLProvider(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-dnsbl-provider: %v", err)
	}
	outf("DNSBL provider %q created with id %d\n", p.Zone, id)
}

func runUpdateDNSBLProvider(c *cmdContext) {
	id, err := parsePosID64("provider-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-dnsbl-provider: %v", err)
	}
	cur, found, err := c.dir.GetDNSBLProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: update-dnsbl-provider: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-dnsbl-provider: provider %d not found", id)
	}
	if err := applyDNSBLProviderFlags(&cur, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-dnsbl-provider: %v", err)
	}
	if _, err := c.dir.UpdateDNSBLProvider(cur); err != nil {
		log.Fatalf("hermex-admin: update-dnsbl-provider: %v", err)
	}
	outf("DNSBL provider %d (%s) updated\n", cur.ID, cur.Zone)
}

func runDeleteDNSBLProvider(c *cmdContext) {
	id, err := parsePosID64("provider-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-dnsbl-provider: %v", err)
	}
	deleted, err := c.dir.DeleteDNSBLProvider(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-dnsbl-provider: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-dnsbl-provider: provider %d not found", id)
	}
	outf("DNSBL provider %d deleted\n", id)
}

func runListDNSBLStatus(c *cmdContext) {
	statuses, err := c.dir.ListDNSBLIPStatuses()
	if err != nil {
		log.Fatalf("hermex-admin: list-dnsbl-status: %v", err)
	}
	stats, err := c.dir.GetDNSBLMonitorStats()
	if err != nil {
		log.Fatalf("hermex-admin: list-dnsbl-status: %v", err)
	}
	printCLIJSON(map[string]any{"stats": stats, "statuses": statuses})
}

func runCLIRescanDNSBL(c *cmdContext) {
	targetIP := ""
	autoPause := true
	for i := 1; i < len(c.args); i++ {
		arg := c.args[i]
		if val, ok := strings.CutPrefix(arg, "--ip="); ok {
			targetIP = strings.TrimSpace(val)
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--auto-pause="); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				log.Fatalf("hermex-admin: run-dnsbl-sweep: %v", err)
			}
			autoPause = *b
			continue
		}
		log.Fatalf("hermex-admin: run-dnsbl-sweep: unknown option %q", arg)
	}
	srv := admin.NewServer(c.dir, c.cfg, cliAdminFallbackSecret(c.cfg.AdminSecret, "run-dnsbl-sweep"))
	srv.SetNodeID(c.cfg.NodeIDValue())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run, err := srv.RunDNSBLSweep(ctx, "cli", targetIP, autoPause, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: run-dnsbl-sweep: %v", err)
	}
	printCLIJSON(run)
}

func runListDNSBLRuns(c *cmdContext) {
	limit := 30
	if len(c.args) > 1 {
		raw, ok := strings.CutPrefix(c.args[1], "--limit=")
		if !ok {
			log.Fatalf("hermex-admin: list-dnsbl-runs: unknown option %q", c.args[1])
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v <= 0 || v > 200 {
			log.Fatalf("hermex-admin: list-dnsbl-runs: invalid limit %q", raw)
		}
		limit = v
	}
	runs, err := c.dir.ListDNSBLCheckRuns(limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-dnsbl-runs: %v", err)
	}
	printCLIJSON(runs)
}

func runShowDNSBLRun(c *cmdContext) {
	id, err := parsePosID64("run-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-dnsbl-run: %v", err)
	}
	run, found, err := c.dir.GetDNSBLCheckRun(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-dnsbl-run: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-dnsbl-run: run %d not found", id)
	}
	printCLIJSON(run)
}

func applyDNSBLSettingsFlags(cfg *directory.DNSBLMonitorSettings, args []string) error {
	for i := range args {
		if err := applyOneDNSBLSettingFlag(cfg, args[i]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneDNSBLSettingFlag(cfg *directory.DNSBLMonitorSettings, arg string) error {
	if ok, err := applyDNSBLSettingBool(cfg, arg); ok || err != nil {
		return err
	}
	if ok, err := applyDNSBLSettingInt(cfg, arg); ok || err != nil {
		return err
	}
	return applyDNSBLSettingList(cfg, arg)
}

func applyDNSBLSettingBool(cfg *directory.DNSBLMonitorSettings, arg string) (bool, error) {
	flags := []struct {
		prefix string
		dst    *bool
	}{
		{"--enabled=", &cfg.Enabled},
		{"--verify-rfc5782=", &cfg.VerifyRFC5782},
		{"--include-server-ips=", &cfg.IncludeServerIPs},
		{"--auto-pause=", &cfg.AutoPauseEnabled},
		{"--prevent-last-ip=", &cfg.PreventPauseLastIP},
		{"--auto-resume=", &cfg.AutoResumeOnDelist},
		{"--notify-delist=", &cfg.NotifyOnDelist},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return true, err
			}
			*flags[i].dst = *b
			return true, nil
		}
	}
	return false, nil
}

func applyDNSBLSettingInt(cfg *directory.DNSBLMonitorSettings, arg string) (bool, error) {
	flags := []struct {
		prefix string
		name   string
		dst    *int
	}{
		{"--interval=", "interval", &cfg.IntervalMinutes},
		{"--timeout=", "timeout", &cfg.DNSTimeoutSec},
		{"--min-hits=", "min-hits", &cfg.AutoPauseMinHits},
		{"--retention-days=", "retention-days", &cfg.HistoryRetentionDays},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			return true, applyIntFlag(flags[i].name, val, flags[i].dst)
		}
	}
	return false, nil
}

func applyDNSBLSettingList(cfg *directory.DNSBLMonitorSettings, arg string) error {
	if val, ok := strings.CutPrefix(arg, "--extra-ips="); ok {
		cfg.ExtraIPs = splitDNSBLCSV(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--alert-targets="); ok {
		ids, err := parseDNSBLIDList(val)
		if err != nil {
			return err
		}
		cfg.AlertTargetIDs = ids
		return nil
	}
	return fmt.Errorf("unknown DNSBL settings option %q", arg)
}

func applyDNSBLProviderFlags(p *directory.DNSBLProvider, args []string) error {
	for i := range args {
		if err := applyOneDNSBLProviderFlag(p, args[i]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneDNSBLProviderFlag(p *directory.DNSBLProvider, arg string) error {
	if ok, err := applyDNSBLProviderTextOrInt(p, arg); ok || err != nil {
		return err
	}
	if val, ok := strings.CutPrefix(arg, "--expected-codes="); ok {
		p.ExpectedCodes = splitDNSBLCSV(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--query-key="); ok {
		p.QueryKey = strings.TrimSpace(val)
		return nil
	}
	if arg == "--clear-query-key" {
		p.QueryKey = ""
		return nil
	}
	return applyDNSBLProviderBool(p, arg)
}

func applyDNSBLProviderTextOrInt(p *directory.DNSBLProvider, arg string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--zone="):
		p.Zone = strings.TrimPrefix(arg, "--zone=")
		return true, nil
	case strings.HasPrefix(arg, "--name="):
		p.Name = strings.TrimPrefix(arg, "--name=")
		return true, nil
	case strings.HasPrefix(arg, "--url="):
		p.InfoURL = strings.TrimPrefix(arg, "--url=")
		return true, nil
	case strings.HasPrefix(arg, "--weight="):
		return true, applyIntFlag("weight", strings.TrimPrefix(arg, "--weight="), &p.Weight)
	default:
		return false, nil
	}
}

func applyDNSBLProviderBool(p *directory.DNSBLProvider, arg string) error {
	flags := []struct {
		prefix string
		dst    *bool
	}{
		{"--ipv6=", &p.IPv6Supported},
		{"--enabled=", &p.Enabled},
	}
	for i := range flags {
		if val, ok := strings.CutPrefix(arg, flags[i].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*flags[i].dst = *b
			return nil
		}
	}
	return fmt.Errorf("unknown DNSBL provider option %q", arg)
}

func splitDNSBLCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		clean := strings.TrimSpace(parts[i])
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func parseDNSBLIDList(raw string) ([]int64, error) {
	parts := splitDNSBLCSV(raw)
	out := make([]int64, 0, len(parts))
	for i := range parts {
		id, err := parsePosID64("alert-target-id", parts[i])
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func cliAdminFallbackSecret(configured, cmd string) []byte {
	if len(configured) >= 16 {
		return []byte(configured)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		log.Fatalf("hermex-admin: %s: %v", cmd, err)
	}
	return secret
}
