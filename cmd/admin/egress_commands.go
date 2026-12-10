package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
)

var egressCommands = []command{
	{
		name:    "list-egress-pools",
		args:    "",
		note:    "list outbound egress IP pools",
		minArgs: 0, maxArgs: 0,
		run: runListEgressPools,
	},
	{
		name:    "show-egress-pool",
		args:    "<pool-id>",
		note:    "show outbound egress IP pool members and daily warmup usage",
		minArgs: 2, maxArgs: 2,
		run: runShowEgressPool,
	},
	{
		name:    "create-egress-pool",
		args:    "<name> [--desc=TEXT] [--default=bool] [--overflow-pool-id=ID] [--strict-local=bool] [--enabled=bool]",
		note:    "create an outbound egress IP pool",
		minArgs: 2, maxArgs: 7,
		run: runCreateEgressPool,
	},
	{
		name:    "update-egress-pool",
		args:    "<pool-id> [--name=N] [--desc=TEXT] [--default=bool] [--overflow-pool-id=ID] [--strict-local=bool] [--enabled=bool]",
		note:    "update an outbound egress IP pool",
		minArgs: 2, maxArgs: 8,
		run: runUpdateEgressPool,
	},
	{
		name:    "delete-egress-pool",
		args:    "<pool-id>",
		note:    "delete an outbound egress IP pool",
		minArgs: 2, maxArgs: 2,
		run: runDeleteEgressPool,
	},
	{
		name:    "add-egress-ip",
		args:    "<pool-id> <ip> <helo-fqdn> [--ptr=FQDN] [--server-id=N] [--weight=N] [--enabled=bool] [--paused=bool] [--pause-reason=TEXT] [--warmup=bool] [--profile=NAME] [--schedule-json=JSON] [--hourly-pacing=bool] [--auto-pause=bool] [--error-threshold=PCT]",
		note:    "add an outbound IP address to an egress pool",
		minArgs: 4, maxArgs: 16,
		run: runAddEgressIP,
	},
	{
		name:    "update-egress-ip",
		args:    "<ip-id> [--pool-id=ID] [--ip=ADDR] [--helo=FQDN] [--ptr=FQDN] [--server-id=N] [--weight=N] [--enabled=bool] [--paused=bool] [--pause-reason=TEXT] [--warmup=bool] [--profile=NAME] [--schedule-json=JSON] [--hourly-pacing=bool] [--auto-pause=bool] [--error-threshold=PCT]",
		note:    "update an outbound egress IP configuration or warmup schedule",
		minArgs: 2, maxArgs: 17,
		run: runUpdateEgressIP,
	},
	{
		name:    "delete-egress-ip",
		args:    "<ip-id>",
		note:    "delete an outbound egress IP",
		minArgs: 2, maxArgs: 2,
		run: runDeleteEgressIP,
	},
	{
		name:    "pause-egress-ip",
		args:    "<ip-id> [reason]",
		note:    "pause an outbound egress IP manually",
		minArgs: 2, maxArgs: 3,
		run: runPauseEgressIP,
	},
	{
		name:    "resume-egress-ip",
		args:    "<ip-id>",
		note:    "resume a paused outbound egress IP",
		minArgs: 2, maxArgs: 2,
		run: runResumeEgressIP,
	},
	{
		name:    "reset-egress-warmup",
		args:    "<ip-id>",
		note:    "reset warmup start timestamp to now for an egress IP",
		minArgs: 2, maxArgs: 2,
		run: runResetEgressWarmup,
	},
	{
		name:    "check-egress-fcrdns",
		args:    "<ip-id>",
		note:    "check PTR and forward A/AAAA FCrDNS match for an egress IP",
		minArgs: 2, maxArgs: 2,
		run: runCheckEgressFCrDNS,
	},
	{
		name:    "set-domain-egress-pool",
		args:    "<domain> <pool-id>",
		note:    "assign an egress pool to a domain (0 clears)",
		minArgs: 3, maxArgs: 3,
		run: runSetDomainEgressPool,
	},
	{
		name:    "set-org-egress-pool",
		args:    "<org-id> <pool-id>",
		note:    "assign an egress pool to an organization (0 clears)",
		minArgs: 3, maxArgs: 3,
		run: runSetOrgEgressPool,
	},
}

func init() {
	commands = append(commands, egressCommands...)
}

func runListEgressPools(c *cmdContext) {
	pools, err := c.dir.ListEgressIPPools()
	if err != nil {
		log.Fatalf("hermex-admin: list-egress-pools: %v", err)
	}
	if len(pools) == 0 {
		outln("no egress IP pools configured")
		return
	}
	outf("%-6s %-22s %-8s %-7s %-8s %-10s %s\n", "ID", "NAME", "DEFAULT", "STRICT", "ENABLED", "OVERFLOW", "DESCRIPTION")
	for idx := range pools {
		p := pools[idx]
		overflow := "-"
		if p.OverflowPoolID != nil {
			overflow = strconv.FormatInt(*p.OverflowPoolID, 10)
		}
		outf("%-6d %-22s %-8t %-7t %-8t %-10s %s\n", p.ID, p.Name, p.IsDefault, p.StrictLocal, p.Enabled, overflow, p.Description)
	}
}

func runShowEgressPool(c *cmdContext) {
	poolID, err := parsePosID64("pool-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-egress-pool: %v", err)
	}
	detail, found, err := c.dir.GetEgressIPPool(poolID)
	if err != nil {
		log.Fatalf("hermex-admin: show-egress-pool: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-egress-pool: pool %d not found", poolID)
	}
	printCLIJSON(detail)
}

func runCreateEgressPool(c *cmdContext) {
	p := directory.EgressIPPool{
		Name:    strings.TrimSpace(c.args[1]),
		Enabled: true,
	}
	if err := applyEgressPoolFlags(&p, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: create-egress-pool: %v", err)
	}
	id, err := c.dir.CreateEgressIPPool(p)
	if err != nil {
		log.Fatalf("hermex-admin: create-egress-pool: %v", err)
	}
	outf("egress pool %q created with id %d\n", p.Name, id)
}

func runUpdateEgressPool(c *cmdContext) {
	poolID, err := parsePosID64("pool-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-pool: %v", err)
	}
	detail, found, err := c.dir.GetEgressIPPool(poolID)
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-pool: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-egress-pool: pool %d not found", poolID)
	}
	p := detail.Pool
	if err := applyEgressPoolFlags(&p, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-egress-pool: %v", err)
	}
	updated, err := c.dir.UpdateEgressIPPool(p)
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-pool: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-egress-pool: pool %d not found", poolID)
	}
	outf("egress pool %d (%s) updated\n", p.ID, p.Name)
}

func runDeleteEgressPool(c *cmdContext) {
	poolID, err := parsePosID64("pool-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-egress-pool: %v", err)
	}
	deleted, err := c.dir.DeleteEgressIPPool(poolID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-egress-pool: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-egress-pool: pool %d not found", poolID)
	}
	outf("egress pool %d deleted\n", poolID)
}

func runAddEgressIP(c *cmdContext) {
	poolID, err := parsePosID64("pool-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: add-egress-ip: %v", err)
	}
	ip := directory.EgressIP{
		PoolID:                  poolID,
		IP:                      c.args[2],
		HeloName:                c.args[3],
		Weight:                  100,
		Enabled:                 true,
		WarmupProfile:           directory.WarmupProfileStandard,
		WarmupHourlyPacing:      true,
		WarmupErrorThresholdPct: 15,
	}
	if err := applyEgressIPFlags(&ip, c.args[4:]); err != nil {
		log.Fatalf("hermex-admin: add-egress-ip: %v", err)
	}
	id, err := c.dir.AddEgressIP(ip)
	if err != nil {
		log.Fatalf("hermex-admin: add-egress-ip: %v", err)
	}
	outf("egress IP %s created with id %d in pool %d\n", ip.IP, id, poolID)
}

func runUpdateEgressIP(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-ip: %v", err)
	}
	cur, found, err := c.dir.GetEgressIP(ipID)
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-ip: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: update-egress-ip: egress IP %d not found", ipID)
	}
	if err := applyEgressIPFlags(&cur, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-egress-ip: %v", err)
	}
	updated, err := c.dir.UpdateEgressIP(cur)
	if err != nil {
		log.Fatalf("hermex-admin: update-egress-ip: %v", err)
	}
	if !updated {
		log.Fatalf("hermex-admin: update-egress-ip: egress IP %d not found", ipID)
	}
	outf("egress IP %d (%s) updated\n", cur.ID, cur.IP)
}

func runDeleteEgressIP(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-egress-ip: %v", err)
	}
	deleted, err := c.dir.DeleteEgressIP(ipID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-egress-ip: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-egress-ip: egress IP %d not found", ipID)
	}
	outf("egress IP %d deleted\n", ipID)
}

func runPauseEgressIP(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: pause-egress-ip: %v", err)
	}
	reason := ""
	if len(c.args) > 2 {
		reason = strings.TrimSpace(c.args[2])
	}
	found, err := c.dir.SetEgressIPPaused(ipID, true, reason)
	if err != nil {
		log.Fatalf("hermex-admin: pause-egress-ip: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: pause-egress-ip: egress IP %d not found", ipID)
	}
	outf("egress IP %d paused\n", ipID)
}

func runResumeEgressIP(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: resume-egress-ip: %v", err)
	}
	found, err := c.dir.SetEgressIPPaused(ipID, false, "")
	if err != nil {
		log.Fatalf("hermex-admin: resume-egress-ip: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: resume-egress-ip: egress IP %d not found", ipID)
	}
	outf("egress IP %d resumed\n", ipID)
}

func runResetEgressWarmup(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: reset-egress-warmup: %v", err)
	}
	found, err := c.dir.ResetEgressIPWarmup(ipID)
	if err != nil {
		log.Fatalf("hermex-admin: reset-egress-warmup: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: reset-egress-warmup: egress IP %d not found", ipID)
	}
	outf("egress IP %d warmup reset\n", ipID)
}

func runCheckEgressFCrDNS(c *cmdContext) {
	ipID, err := parsePosID64("ip-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: check-egress-fcrdns: %v", err)
	}
	item, found, err := c.dir.GetEgressIP(ipID)
	if err != nil {
		log.Fatalf("hermex-admin: check-egress-fcrdns: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: check-egress-fcrdns: egress IP %d not found", ipID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	printCLIJSON(admin.CheckEgressIPFCrDNS(ctx, net.DefaultResolver, item.IP, item.HeloName, item.PTRHost))
}

func runSetDomainEgressPool(c *cmdContext) {
	domID, err := resolveDomainID(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-egress-pool: %v", err)
	}
	poolID, err := parseNonNegID64("pool-id", c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-egress-pool: %v", err)
	}
	if err := c.dir.SetEgressPoolAssignment(directory.EgressScopeDomain, domID, poolID); err != nil {
		log.Fatalf("hermex-admin: set-domain-egress-pool: %v", err)
	}
	if poolID == 0 {
		outf("domain %s egress pool assignment cleared\n", c.args[1])
		return
	}
	outf("domain %s assigned to egress pool %d\n", c.args[1], poolID)
}

func runSetOrgEgressPool(c *cmdContext) {
	orgID, err := parsePosID64("org-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-org-egress-pool: %v", err)
	}
	poolID, err := parseNonNegID64("pool-id", c.args[2])
	if err != nil {
		log.Fatalf("hermex-admin: set-org-egress-pool: %v", err)
	}
	if err := c.dir.SetEgressPoolAssignment(directory.EgressScopeOrg, orgID, poolID); err != nil {
		log.Fatalf("hermex-admin: set-org-egress-pool: %v", err)
	}
	if poolID == 0 {
		outf("organization %d egress pool assignment cleared\n", orgID)
		return
	}
	outf("organization %d assigned to egress pool %d\n", orgID, poolID)
}

func parsePosID64(label, raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid %s %q", label, raw)
	}
	return id, nil
}

func parseNonNegID64(label, raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id < 0 {
		return 0, fmt.Errorf("invalid %s %q", label, raw)
	}
	return id, nil
}

func applyEgressPoolFlags(p *directory.EgressIPPool, args []string) error {
	for idx := range args {
		if err := applyOnePoolFlag(p, args[idx]); err != nil {
			return err
		}
	}
	return nil
}

func applyOnePoolFlag(p *directory.EgressIPPool, arg string) error {
	if handled, err := applyPoolTextOrOverflowFlag(p, arg); handled || err != nil {
		return err
	}
	return applyPoolBoolFlag(p, arg)
}

func applyPoolTextOrOverflowFlag(p *directory.EgressIPPool, arg string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--name="):
		p.Name = strings.TrimPrefix(arg, "--name=")
		return true, nil
	case strings.HasPrefix(arg, "--desc="):
		p.Description = strings.TrimPrefix(arg, "--desc=")
		return true, nil
	case strings.HasPrefix(arg, "--overflow-pool-id="):
		raw := strings.TrimPrefix(arg, "--overflow-pool-id=")
		id, err := parseNonNegID64("overflow-pool-id", raw)
		if err != nil {
			return true, err
		}
		if id == 0 {
			p.OverflowPoolID = nil
		} else {
			p.OverflowPoolID = &id
		}
		return true, nil
	default:
		return false, nil
	}
}

func applyPoolBoolFlag(p *directory.EgressIPPool, arg string) error {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--default=", &p.IsDefault},
		{"--strict-local=", &p.StrictLocal},
		{"--enabled=", &p.Enabled},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*flags[idx].target = *b
			return nil
		}
	}
	return fmt.Errorf("unknown egress pool option %q", arg)
}

func applyEgressIPFlags(ip *directory.EgressIP, args []string) error {
	for idx := range args {
		if err := applyOneEgressIPFlag(ip, args[idx]); err != nil {
			return err
		}
	}
	return nil
}

func applyOneEgressIPFlag(ip *directory.EgressIP, arg string) error {
	if handled := applyEgressIPTextFlag(ip, arg); handled {
		return nil
	}
	if handled, err := applyEgressIPIntFlag(ip, arg); handled || err != nil {
		return err
	}
	return applyEgressIPBoolFlag(ip, arg)
}

func applyEgressIPTextFlag(ip *directory.EgressIP, arg string) bool {
	fields := []struct {
		prefix string
		target *string
	}{
		{"--ip=", &ip.IP},
		{"--helo=", &ip.HeloName},
		{"--ptr=", &ip.PTRHost},
		{"--pause-reason=", &ip.PauseReason},
		{"--profile=", &ip.WarmupProfile},
		{"--schedule-json=", &ip.WarmupScheduleJSON},
	}
	for idx := range fields {
		if val, ok := strings.CutPrefix(arg, fields[idx].prefix); ok {
			*fields[idx].target = val
			return true
		}
	}
	return false
}

func applyEgressIPIntFlag(ip *directory.EgressIP, arg string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--pool-id="):
		id, err := parsePosID64("pool-id", strings.TrimPrefix(arg, "--pool-id="))
		if err != nil {
			return true, err
		}
		ip.PoolID = id
		return true, nil
	case strings.HasPrefix(arg, "--server-id="):
		return true, applyEgressServerIDFlag(ip, strings.TrimPrefix(arg, "--server-id="))
	case strings.HasPrefix(arg, "--weight="):
		return true, applyIntFlag("weight", strings.TrimPrefix(arg, "--weight="), &ip.Weight)
	case strings.HasPrefix(arg, "--error-threshold="):
		return true, applyIntFlag("error-threshold", strings.TrimPrefix(arg, "--error-threshold="), &ip.WarmupErrorThresholdPct)
	default:
		return false, nil
	}
}

func applyEgressServerIDFlag(ip *directory.EgressIP, raw string) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid server-id %q", raw)
	}
	if v < 0 {
		ip.ServerID = nil
		return nil
	}
	ip.ServerID = &v
	return nil
}

func applyIntFlag(name, raw string, dst *int) error {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid %s %q", name, raw)
	}
	*dst = v
	return nil
}

func applyEgressIPBoolFlag(ip *directory.EgressIP, arg string) error {
	flags := []struct {
		prefix string
		target *bool
	}{
		{"--enabled=", &ip.Enabled},
		{"--paused=", &ip.Paused},
		{"--warmup=", &ip.WarmupEnabled},
		{"--hourly-pacing=", &ip.WarmupHourlyPacing},
		{"--auto-pause=", &ip.WarmupAutoPause},
	}
	for idx := range flags {
		if val, ok := strings.CutPrefix(arg, flags[idx].prefix); ok {
			b, err := parseOnOffFlag(val)
			if err != nil {
				return err
			}
			*flags[idx].target = *b
			return nil
		}
	}
	return fmt.Errorf("unknown egress IP option %q", arg)
}
