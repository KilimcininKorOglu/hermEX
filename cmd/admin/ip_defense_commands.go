package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var ipDefenseCommands = []command{
	{name: "show-ip-defense-settings", args: "", note: "show built-in IP defense and tarpit settings", minArgs: 0, maxArgs: 0, run: runShowIPDefenseSettings},
	{name: "set-ip-defense-settings", args: "[--enabled=bool] [--auth-fail-threshold=N] [--rcpt-enum-threshold=N] [--vrfy-enum-threshold=N] [--web-enum-threshold=N] [--window-seconds=N] [--ban-step1-seconds=N] [--ban-step2-seconds=N] [--ban-step3-seconds=N] [--escalation-window-hours=N] [--tarpit-enabled=bool] [--tarpit-base-ms=N] [--tarpit-max-ms=N] [--tarpit-max-concurrent=N] [--exempt-loopback=bool] [--exempt-private=bool] [--event-retention-days=N]", note: "update IP defense and tarpit settings", minArgs: 1, maxArgs: 18, run: runSetIPDefenseSettings},
	{name: "ip-defense-stats", args: "", note: "show active IP bans and 24-hour defense totals", minArgs: 0, maxArgs: 0, run: runIPDefenseStats},
	{name: "list-ip-bans", args: "[--include-expired=bool]", note: "list IP/CIDR bans", minArgs: 1, maxArgs: 2, run: runListIPBans},
	{name: "ban-ip", args: "<ip-or-cidr> [--ttl-seconds=N] [--permanent=bool] [--reason=TEXT]", note: "add or update a manual IP/CIDR ban", minArgs: 2, maxArgs: 5, run: runBanIP},
	{name: "unban-ip", args: "<ip-or-cidr-or-id>", note: "remove an IP/CIDR ban", minArgs: 2, maxArgs: 2, run: runUnbanIP},
	{name: "list-ip-allowlist", args: "", note: "list IP defense allowlist entries", minArgs: 0, maxArgs: 0, run: runListIPAllowlist},
	{name: "add-ip-allowlist", args: "<ip-or-cidr> [--note=TEXT]", note: "add an IP/CIDR entry to the allowlist", minArgs: 2, maxArgs: 3, run: runAddIPAllowlist},
	{name: "delete-ip-allowlist", args: "<id>", note: "delete an IP defense allowlist entry", minArgs: 2, maxArgs: 2, run: runDeleteIPAllowlist},
	{name: "list-ip-defense-events", args: "[--ip=ADDR] [--protocol=PROTO] [--kind=KIND] [--action=ACT] [--limit=N] [--offset=N]", note: "list recent IP defense events", minArgs: 1, maxArgs: 7, run: runListIPDefenseEvents},
	{name: "prune-ip-defense", args: "", note: "prune expired IP bans, stale counters, and aged events", minArgs: 0, maxArgs: 0, run: runPruneIPDefense},
	{name: "test-ip-defense", args: "<ip> [--kind=KIND]", note: "dry-run evaluate an IP against exemptions, bans, and tarpit", minArgs: 2, maxArgs: 3, run: runTestIPDefense},
}

func init() {
	commands = append(commands, ipDefenseCommands...)
}

func runShowIPDefenseSettings(c *cmdContext) {
	cfg, err := c.dir.GetIPDefenseSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-ip-defense-settings: %v", err)
	}
	printJSONCLI("show-ip-defense-settings", cfg)
}

func runSetIPDefenseSettings(c *cmdContext) {
	cfg, err := c.dir.GetIPDefenseSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-ip-defense-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applyIPDefenseCLIFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-ip-defense-settings: %v", err)
		}
	}
	if err := c.dir.SetIPDefenseSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-ip-defense-settings: %v", err)
	}
	updated, err := c.dir.GetIPDefenseSettings()
	if err != nil {
		printJSONCLI("set-ip-defense-settings", cfg)
		return
	}
	printJSONCLI("set-ip-defense-settings", updated)
}

func applyIPDefenseCLIFlag(arg string, cfg *directory.IPDefenseSettings) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if applied, err := applyIPDefenseBoolFlag(key, val, cfg); applied {
		return err
	}
	return applyIPDefenseIntFlag(key, val, cfg)
}

func applyIPDefenseBoolFlag(key, val string, cfg *directory.IPDefenseSettings) (bool, error) {
	var dst *bool
	switch key {
	case "--enabled":
		dst = &cfg.Enabled
	case "--tarpit-enabled":
		dst = &cfg.TarpitEnabled
	case "--exempt-loopback":
		dst = &cfg.ExemptLoopback
	case "--exempt-private":
		dst = &cfg.ExemptPrivate
	default:
		return false, nil
	}
	b, err := strconv.ParseBool(val)
	if err != nil {
		return true, fmt.Errorf("invalid bool for %s: %q", key, val)
	}
	*dst = b
	return true, nil
}

func applyIPDefenseIntFlag(key, val string, cfg *directory.IPDefenseSettings) error {
	dst := ipDefenseIntTarget(key, cfg)
	if dst == nil {
		return fmt.Errorf("unknown flag %q", key)
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return fmt.Errorf("invalid integer for %s: %q", key, val)
	}
	*dst = n
	return nil
}

func ipDefenseIntTarget(key string, cfg *directory.IPDefenseSettings) *int {
	targets := map[string]*int{
		"--auth-fail-threshold":     &cfg.AuthFailThreshold,
		"--rcpt-enum-threshold":     &cfg.RcptEnumThreshold,
		"--vrfy-enum-threshold":     &cfg.VrfyEnumThreshold,
		"--web-enum-threshold":      &cfg.WebEnumThreshold,
		"--window-seconds":          &cfg.WindowSeconds,
		"--ban-step1-seconds":       &cfg.BanStep1Seconds,
		"--ban-step2-seconds":       &cfg.BanStep2Seconds,
		"--ban-step3-seconds":       &cfg.BanStep3Seconds,
		"--escalation-window-hours": &cfg.BanEscalationWindowHours,
		"--tarpit-base-ms":          &cfg.TarpitBaseMS,
		"--tarpit-max-ms":           &cfg.TarpitMaxMS,
		"--tarpit-max-concurrent":   &cfg.TarpitMaxConcurrent,
		"--event-retention-days":    &cfg.EventRetentionDays,
	}
	return targets[key]
}

func runIPDefenseStats(c *cmdContext) {
	st, err := c.dir.GetIPDefenseStats(time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: ip-defense-stats: %v", err)
	}
	printJSONCLI("ip-defense-stats", st)
}

func runListIPBans(c *cmdContext) {
	inc := false
	for _, arg := range c.args[1:] {
		val, ok := strings.CutPrefix(arg, "--include-expired=")
		if !ok {
			log.Fatalf("hermex-admin: list-ip-bans: unknown flag %q", arg)
		}
		b, err := strconv.ParseBool(val)
		if err != nil {
			log.Fatalf("hermex-admin: list-ip-bans: invalid bool %q", val)
		}
		inc = b
	}
	bans, err := c.dir.ListIPDefenseBans(inc, time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: list-ip-bans: %v", err)
	}
	printJSONCLI("list-ip-bans", map[string]any{"bans": bans})
}

func runBanIP(c *cmdContext) {
	ttl := int64(3600)
	permanent := false
	reason := ""
	for _, arg := range c.args[2:] {
		var err error
		ttl, permanent, reason, err = applyBanIPFlag(arg, ttl, permanent, reason)
		if err != nil {
			log.Fatalf("hermex-admin: ban-ip: %v", err)
		}
	}
	expiresAt := time.Now().UTC().Unix() + ttl
	if permanent {
		expiresAt = 0
	}
	ban, err := c.dir.UpsertIPDefenseBan(directory.IPDefenseBan{
		Target:    c.args[1],
		Reason:    reason,
		Source:    directory.IPDefenseSourceManual,
		Permanent: permanent,
		ExpiresAt: expiresAt,
		CreatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: ban-ip: %v", err)
	}
	printJSONCLI("ban-ip", ban)
}

func applyBanIPFlag(arg string, ttl int64, perm bool, reason string) (int64, bool, string, error) {
	if v, ok := strings.CutPrefix(arg, "--ttl-seconds="); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 30 {
			return 0, false, "", fmt.Errorf("invalid ttl-seconds %q", v)
		}
		return n, perm, reason, nil
	}
	if v, ok := strings.CutPrefix(arg, "--permanent="); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return 0, false, "", fmt.Errorf("invalid permanent %q", v)
		}
		return ttl, b, reason, nil
	}
	if v, ok := strings.CutPrefix(arg, "--reason="); ok {
		return ttl, perm, v, nil
	}
	return 0, false, "", fmt.Errorf("unknown flag %q", arg)
}

func runUnbanIP(c *cmdContext) {
	raw := strings.TrimSpace(c.args[1])
	var (
		cur     directory.IPDefenseBan
		deleted bool
		err     error
	)
	if id, parseErr := strconv.ParseInt(raw, 10, 64); parseErr == nil && id > 0 {
		cur, deleted, err = c.dir.DeleteIPDefenseBan(id)
	} else {
		cur, deleted, err = c.dir.DeleteIPDefenseBanByTarget(raw)
	}
	if err != nil {
		log.Fatalf("hermex-admin: unban-ip: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: unban-ip: target %q not found", raw)
	}
	printJSONCLI("unban-ip", map[string]any{"deleted": true, "id": cur.ID, "target": cur.Target})
}

func runListIPAllowlist(c *cmdContext) {
	items, err := c.dir.ListIPDefenseAllowlist()
	if err != nil {
		log.Fatalf("hermex-admin: list-ip-allowlist: %v", err)
	}
	printJSONCLI("list-ip-allowlist", map[string]any{"allowlist": items})
}

func runAddIPAllowlist(c *cmdContext) {
	note := ""
	for _, arg := range c.args[2:] {
		v, ok := strings.CutPrefix(arg, "--note=")
		if !ok {
			log.Fatalf("hermex-admin: add-ip-allowlist: unknown flag %q", arg)
		}
		note = v
	}
	entry, err := c.dir.CreateIPDefenseAllowEntry(directory.IPDefenseAllowEntry{
		Target: c.args[1], Note: note, CreatedBy: "cli",
	})
	if err != nil {
		log.Fatalf("hermex-admin: add-ip-allowlist: %v", err)
	}
	printJSONCLI("add-ip-allowlist", entry)
}

func runDeleteIPAllowlist(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-ip-allowlist: invalid id %q", c.args[1])
	}
	deleted, err := c.dir.DeleteIPDefenseAllowEntry(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-ip-allowlist: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-ip-allowlist: id %d not found", id)
	}
	printJSONCLI("delete-ip-allowlist", map[string]any{"deleted": true, "id": id})
}

func runListIPDefenseEvents(c *cmdContext) {
	f := directory.IPDefenseEventFilter{Limit: 100}
	for _, arg := range c.args[1:] {
		if err := applyIPDefenseEventFlag(arg, &f); err != nil {
			log.Fatalf("hermex-admin: list-ip-defense-events: %v", err)
		}
	}
	items, err := c.dir.ListIPDefenseEvents(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-ip-defense-events: %v", err)
	}
	printJSONCLI("list-ip-defense-events", map[string]any{"events": items})
}

func applyIPDefenseEventFlag(arg string, f *directory.IPDefenseEventFilter) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if setIPDefenseEventStrFlag(key, val, f) {
		return nil
	}
	return applyIPDefenseEventIntFlag(key, val, f)
}

func setIPDefenseEventStrFlag(key, val string, f *directory.IPDefenseEventFilter) bool {
	val = strings.TrimSpace(val)
	switch key {
	case "--ip":
		f.ClientKey = val
	case "--protocol":
		f.Protocol = val
	case "--kind":
		f.Kind = val
	case "--action":
		f.Action = val
	default:
		return false
	}
	return true
}

func applyIPDefenseEventIntFlag(key, val string, f *directory.IPDefenseEventFilter) error {
	n, err := strconv.Atoi(val)
	if err != nil {
		return fmt.Errorf("invalid integer for %s: %q", key, val)
	}
	switch key {
	case "--limit":
		if n < 1 {
			return fmt.Errorf("invalid limit %q", val)
		}
		f.Limit = n
	case "--offset":
		if n < 0 {
			return fmt.Errorf("invalid offset %q", val)
		}
		f.Offset = n
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
	return nil
}

func runPruneIPDefense(c *cmdContext) {
	bans, counters, events, err := c.dir.PruneIPDefenseData(time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: prune-ip-defense: %v", err)
	}
	printJSONCLI("prune-ip-defense", map[string]any{
		"bans_removed": bans, "counters_removed": counters, "events_removed": events,
	})
}

func runTestIPDefense(c *cmdContext) {
	kind := ""
	for _, arg := range c.args[2:] {
		v, ok := strings.CutPrefix(arg, "--kind=")
		if !ok {
			log.Fatalf("hermex-admin: test-ip-defense: unknown flag %q", arg)
		}
		kind = strings.TrimSpace(v)
	}
	addr, ok := directory.ParseIPAddr(c.args[1])
	if !ok {
		log.Fatalf("hermex-admin: test-ip-defense: invalid ip %q", c.args[1])
	}
	res := evalIPDefenseCLI(c, addr.String(), kind)
	printJSONCLI("test-ip-defense", res)
}

func evalIPDefenseCLI(c *cmdContext, ipStr, kind string) map[string]any {
	cfg, err := c.dir.GetIPDefenseSettings()
	if err != nil {
		log.Fatalf("hermex-admin: test-ip-defense: %v", err)
	}
	allow, err := c.dir.ListIPDefenseAllowlist()
	if err != nil {
		log.Fatalf("hermex-admin: test-ip-defense: %v", err)
	}
	if exempt, why := directory.IsIPExempt(ipStr, cfg, allow); exempt {
		return map[string]any{"allowed": true, "exempt": true, "exempt_reason": why}
	}
	bans, err := c.dir.ListIPDefenseBans(false, time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: test-ip-defense: %v", err)
	}
	if blocked, matched := matchCLIActiveBan(bans, ipStr); matched {
		return blocked
	}
	return map[string]any{"allowed": true, "tarpit_delay_ms": cliBaseTarpitMS(cfg, kind)}
}

func matchCLIActiveBan(bans []directory.IPDefenseBan, ipStr string) (map[string]any, bool) {
	for i := range bans {
		if directory.TargetMatchesIP(bans[i].Target, ipStr) {
			return map[string]any{
				"allowed": false, "blocked": true, "matched_target": bans[i].Target,
				"reason": bans[i].Reason, "escalation_level": bans[i].EscalationLevel,
				"expires_at": bans[i].ExpiresAt, "permanent": bans[i].Permanent,
			}, true
		}
	}
	return nil, false
}

func cliBaseTarpitMS(cfg directory.IPDefenseSettings, kind string) int {
	if cfg.Enabled && cfg.TarpitEnabled && cfg.TarpitBaseMS > 0 && kind != "" {
		return cfg.TarpitBaseMS
	}
	return 0
}
