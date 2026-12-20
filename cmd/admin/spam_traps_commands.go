package main

import (
	"log"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var spamTrapCommands = []command{
	{name: "show-spam-trap-settings", args: "", note: "show SMTP spam trap settings", minArgs: 0, maxArgs: 0, run: runShowSpamTrapSettings},
	{name: "set-spam-trap-settings", args: "[--enabled=bool] [--default-action=sink|reject] [--drop-mixed=bool] [--auto-train-bayes=bool] [--bayes-weight=1..5] [--bayes-dedup-hours=N] [--auto-block-ip=bool] [--block-ip-threshold=N] [--block-ip-ttl-hours=N] [--auto-block-domain=bool] [--block-domain-threshold=N] [--block-window-minutes=N] [--protect-free-providers=bool] [--exempt-ips=a,b] [--exempt-domains=a,b] [--alert-targets=1,2] [--retention-days=N]", note: "update SMTP spam trap settings", minArgs: 1, maxArgs: 18, run: runSetSpamTrapSettings},
	{name: "list-spam-traps", args: "[--domain-id=ID]", note: "list configured spam trap addresses", minArgs: 1, maxArgs: 2, run: runListSpamTraps},
	{name: "create-spam-trap", args: "<address> [--type=pristine|recycled] [--action=sink|reject] [--enabled=bool] [--note=TEXT]", note: "create a spam trap address", minArgs: 2, maxArgs: 6, run: runCreateSpamTrap},
	{name: "update-spam-trap", args: "<id> [--type=pristine|recycled] [--action=sink|reject] [--enabled=bool] [--note=TEXT]", note: "update a spam trap address", minArgs: 2, maxArgs: 6, run: runUpdateSpamTrap},
	{name: "delete-spam-trap", args: "<id>", note: "delete a spam trap address", minArgs: 2, maxArgs: 2, run: runDeleteSpamTrap},
	{name: "list-spam-trap-hits", args: "[--trap-id=ID] [--ip=ADDR] [--sender-domain=DOM] [--limit=N]", note: "list recent spam trap hits", minArgs: 1, maxArgs: 5, run: runListSpamTrapHits},
	{name: "spam-trap-stats", args: "[--hours=N]", note: "show aggregated spam trap statistics", minArgs: 1, maxArgs: 2, run: runSpamTrapStats},
	{name: "list-spam-trap-blocked-ips", args: "[--include-expired=bool]", note: "list blocked client IPs", minArgs: 1, maxArgs: 2, run: runListSpamTrapBlockedIPs},
	{name: "block-spam-trap-ip", args: "<ip> [--ttl-hours=N] [--reason=TEXT]", note: "block a client IP at SMTP MAIL FROM", minArgs: 2, maxArgs: 4, run: runBlockSpamTrapIP},
	{name: "unblock-spam-trap-ip", args: "<ip>", note: "remove a spam trap IP block", minArgs: 2, maxArgs: 2, run: runUnblockSpamTrapIP},
	{name: "prune-spam-traps", args: "", note: "prune expired IP blocks and old hit records", minArgs: 0, maxArgs: 0, run: runPruneSpamTraps},
	{name: "test-spam-trap", args: "<address> [--ip=ADDR] [--from=EMAIL]", note: "dry-run evaluate spam trap policy", minArgs: 2, maxArgs: 4, run: runTestSpamTrap},
}

func init() {
	commands = append(commands, spamTrapCommands...)
}

func runShowSpamTrapSettings(c *cmdContext) {
	cfg, err := c.dir.GetSpamTrapSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-spam-trap-settings: %v", err)
	}
	printCLIJSON(cfg)
}

func runSetSpamTrapSettings(c *cmdContext) {
	cfg, err := c.dir.GetSpamTrapSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-spam-trap-settings: %v", err)
	}
	if err := applySpamTrapSettingsFlags(&cfg, c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: set-spam-trap-settings: %v", err)
	}
	if err := c.dir.SetSpamTrapSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-spam-trap-settings: %v", err)
	}
	saved, err := c.dir.GetSpamTrapSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-spam-trap-settings: %v", err)
	}
	printCLIJSON(saved)
}

func applySpamTrapSettingsFlags(cfg *directory.SpamTrapSettings, args []string) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return errBadFlag(args[i])
		}
		if err := applyOneSpamTrapFlag(cfg, k, v); err != nil {
			return err
		}
	}
	return nil
}

func applyOneSpamTrapFlag(cfg *directory.SpamTrapSettings, k, v string) error {
	if handled, err := applySpamTrapBoolFlag(cfg, k, v); handled {
		return err
	}
	if handled, err := applySpamTrapIntFlag(cfg, k, v); handled {
		return err
	}
	return applySpamTrapListFlag(cfg, k, v)
}

func applySpamTrapBoolFlag(cfg *directory.SpamTrapSettings, k, v string) (bool, error) {
	targets := map[string]*bool{
		"--enabled":                &cfg.Enabled,
		"--drop-mixed":             &cfg.DropMixedRecipients,
		"--auto-train-bayes":       &cfg.AutoTrainBayes,
		"--auto-block-ip":          &cfg.AutoBlockIP,
		"--auto-block-domain":      &cfg.AutoBlockDomain,
		"--protect-free-providers": &cfg.ProtectFreeProviders,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true, err
	}
	*dst = b
	return true, nil
}

func applySpamTrapIntFlag(cfg *directory.SpamTrapSettings, k, v string) (bool, error) {
	targets := map[string]*int{
		"--bayes-weight":           &cfg.BayesWeight,
		"--bayes-dedup-hours":      &cfg.BayesDedupHours,
		"--block-ip-threshold":     &cfg.BlockIPThreshold,
		"--block-ip-ttl-hours":     &cfg.BlockIPTTLHours,
		"--block-domain-threshold": &cfg.BlockDomainThreshold,
		"--block-window-minutes":   &cfg.BlockWindowMinutes,
		"--retention-days":         &cfg.HitRetentionDays,
	}
	dst, ok := targets[k]
	if !ok {
		return false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true, err
	}
	*dst = n
	return true, nil
}

func applySpamTrapListFlag(cfg *directory.SpamTrapSettings, k, v string) error {
	switch k {
	case "--default-action":
		cfg.DefaultSMTPAction = v
	case "--exempt-ips":
		cfg.ExemptIPs = splitCLICSV(v)
	case "--exempt-domains":
		cfg.ExemptDomains = splitCLICSV(v)
	case "--alert-targets":
		ids, err := parseCLIInt64CSV(v)
		if err != nil {
			return err
		}
		cfg.AlertTargetIDs = ids
	default:
		return errBadFlag(k)
	}
	return nil
}

func runListSpamTraps(c *cmdContext) {
	all := true
	var domIDs []int64
	for i := 1; i < len(c.args); i++ {
		if raw, ok := strings.CutPrefix(c.args[i], "--domain-id="); ok {
			id, err := parsePosID64("domain-id", raw)
			if err != nil {
				log.Fatalf("hermex-admin: list-spam-traps: %v", err)
			}
			all = false
			domIDs = []int64{id}
		} else {
			log.Fatalf("hermex-admin: list-spam-traps: unknown flag %q", c.args[i])
		}
	}
	list, err := c.dir.ListSpamTraps(all, domIDs)
	if err != nil {
		log.Fatalf("hermex-admin: list-spam-traps: %v", err)
	}
	printCLIJSON(list)
}

func runCreateSpamTrap(c *cmdContext) {
	in := directory.SpamTrap{Address: c.args[1], TrapType: directory.SpamTrapTypePristine, Enabled: true, CreatedBy: "cli"}
	if err := applySpamTrapItemFlags(&in, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: create-spam-trap: %v", err)
	}
	created, err := c.dir.CreateSpamTrap(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-spam-trap: %v", err)
	}
	printCLIJSON(created)
}

func runUpdateSpamTrap(c *cmdContext) {
	id, err := parsePosID64("trap-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: update-spam-trap: %v", err)
	}
	cur, found, err := c.dir.GetSpamTrap(id)
	if err != nil || !found {
		log.Fatalf("hermex-admin: update-spam-trap: trap %d not found", id)
	}
	if err := applySpamTrapItemFlags(&cur, c.args[2:]); err != nil {
		log.Fatalf("hermex-admin: update-spam-trap: %v", err)
	}
	saved, ok, err := c.dir.UpdateSpamTrap(cur)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: update-spam-trap: %v", err)
	}
	printCLIJSON(saved)
}

func applySpamTrapItemFlags(in *directory.SpamTrap, args []string) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return errBadFlag(args[i])
		}
		switch k {
		case "--type":
			in.TrapType = v
		case "--action":
			in.SMTPAction = v
		case "--enabled":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return err
			}
			in.Enabled = b
		case "--note":
			in.Note = v
		default:
			return errBadFlag(k)
		}
	}
	return nil
}

func runDeleteSpamTrap(c *cmdContext) {
	id, err := parsePosID64("trap-id", c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: delete-spam-trap: %v", err)
	}
	deleted, err := c.dir.DeleteSpamTrap(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-spam-trap: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-spam-trap: trap %d not found", id)
	}
	outf("spam trap %d deleted\n", id)
}

func runListSpamTrapHits(c *cmdContext) {
	f := directory.SpamTrapHitFilter{AllScopes: true, Limit: 50}
	for i := 1; i < len(c.args); i++ {
		if err := applySpamTrapHitFlag(&f, c.args[i]); err != nil {
			log.Fatalf("hermex-admin: list-spam-trap-hits: %v", err)
		}
	}
	hits, err := c.dir.ListSpamTrapHits(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-spam-trap-hits: %v", err)
	}
	printCLIJSON(hits)
}

func applySpamTrapHitFlag(f *directory.SpamTrapHitFilter, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return errBadFlag(arg)
	}
	switch k {
	case "--trap-id":
		id, err := parsePosID64("trap-id", v)
		if err != nil {
			return err
		}
		f.TrapID = id
	case "--ip":
		f.RemoteIP = v
	case "--sender-domain":
		f.SenderDomain = v
	case "--limit":
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return errBadFlag(arg)
		}
		f.Limit = n
	default:
		return errBadFlag(k)
	}
	return nil
}

func runSpamTrapStats(c *cmdContext) {
	hours := 24
	for i := 1; i < len(c.args); i++ {
		raw, ok := strings.CutPrefix(c.args[i], "--hours=")
		if !ok {
			log.Fatalf("hermex-admin: spam-trap-stats: unknown flag %q", c.args[i])
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 8760 {
			log.Fatalf("hermex-admin: spam-trap-stats: invalid hours %q", raw)
		}
		hours = n
	}
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Unix()
	stats, err := c.dir.GetSpamTrapStats(true, nil, since)
	if err != nil {
		log.Fatalf("hermex-admin: spam-trap-stats: %v", err)
	}
	printCLIJSON(stats)
}

func runListSpamTrapBlockedIPs(c *cmdContext) {
	includeExpired := false
	for i := 1; i < len(c.args); i++ {
		raw, ok := strings.CutPrefix(c.args[i], "--include-expired=")
		if !ok {
			log.Fatalf("hermex-admin: list-spam-trap-blocked-ips: unknown flag %q", c.args[i])
		}
		b, err := strconv.ParseBool(raw)
		if err != nil {
			log.Fatalf("hermex-admin: list-spam-trap-blocked-ips: %v", err)
		}
		includeExpired = b
	}
	list, err := c.dir.ListSpamTrapBlockedIPs(includeExpired, time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: list-spam-trap-blocked-ips: %v", err)
	}
	printCLIJSON(list)
}

func runBlockSpamTrapIP(c *cmdContext) {
	addr, err := netip.ParseAddr(strings.TrimSpace(c.args[1]))
	if err != nil || addr.Unmap().IsLoopback() {
		log.Fatalf("hermex-admin: block-spam-trap-ip: invalid or loopback IP %q", c.args[1])
	}
	ttl, reason, err := parseBlockIPFlags(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: block-spam-trap-ip: %v", err)
	}
	now := time.Now().UTC().Unix()
	var exp int64
	if ttl > 0 {
		exp = now + int64(ttl)*3600
	}
	if err := c.dir.UpsertSpamTrapBlockedIP(directory.SpamTrapBlockedIP{
		IP: addr.Unmap().String(), Reason: reason, HitCount: 1, FirstHitAt: now, LastHitAt: now, ExpiresAt: exp, CreatedBy: "cli",
	}); err != nil {
		log.Fatalf("hermex-admin: block-spam-trap-ip: %v", err)
	}
	outf("blocked IP %s (expires_at=%d)\n", addr.Unmap().String(), exp)
}

func parseBlockIPFlags(args []string) (int, string, error) {
	ttl := 24
	reason := "manual block"
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return 0, "", errBadFlag(args[i])
		}
		if k == "--reason" {
			reason = v
			continue
		}
		if k != "--ttl-hours" {
			return 0, "", errBadFlag(k)
		}
		n, pErr := strconv.Atoi(v)
		if pErr != nil || n < 0 || n > 8760 {
			return 0, "", errBadFlag(args[i])
		}
		ttl = n
	}
	return ttl, reason, nil
}

func runUnblockSpamTrapIP(c *cmdContext) {
	deleted, err := c.dir.DeleteSpamTrapBlockedIP(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: unblock-spam-trap-ip: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: unblock-spam-trap-ip: IP %q not found", c.args[1])
	}
	outf("unblocked IP %s\n", c.args[1])
}

func runPruneSpamTraps(c *cmdContext) {
	cfg, err := c.dir.GetSpamTrapSettings()
	if err != nil {
		log.Fatalf("hermex-admin: prune-spam-traps: %v", err)
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.HitRetentionDays) * 24 * time.Hour).Unix()
	expiredIPs, prunedHits, err := c.dir.PruneSpamTrapData(now.Unix(), cutoff)
	if err != nil {
		log.Fatalf("hermex-admin: prune-spam-traps: %v", err)
	}
	printCLIJSON(map[string]any{"expired_ips": expiredIPs, "pruned_hits": prunedHits})
}

func runTestSpamTrap(c *cmdContext) {
	addr := c.args[1]
	ip := ""
	mailFrom := ""
	for i := 2; i < len(c.args); i++ {
		k, v, ok := strings.Cut(c.args[i], "=")
		if !ok {
			log.Fatalf("hermex-admin: test-spam-trap: invalid flag %q", c.args[i])
		}
		switch k {
		case "--ip":
			ip = v
		case "--from":
			mailFrom = v
		default:
			log.Fatalf("hermex-admin: test-spam-trap: unknown flag %q", k)
		}
	}
	out := evaluateSpamTrapCLI(c, addr, ip, mailFrom)
	printCLIJSON(out)
}

func evaluateSpamTrapCLI(c *cmdContext, addr, ip, mailFrom string) map[string]any {
	cfg, err := c.dir.GetSpamTrapSettings()
	if err != nil {
		log.Fatalf("hermex-admin: test-spam-trap: %v", err)
	}
	out := map[string]any{"enabled": cfg.Enabled, "matched_trap": false, "ip_blocked": false, "would_action": "deliver"}
	if !cfg.Enabled {
		return out
	}
	evaluateCLITrapIP(c, cfg, ip, out)
	evaluateCLITrapMatch(c, cfg, addr, out)
	if _, dom, ok := strings.Cut(strings.ToLower(strings.TrimSpace(mailFrom)), "@"); ok {
		out["free_provider"] = directory.IsSpamTrapFreeProvider(dom)
		out["domain_exempt"] = directory.IsSpamTrapDomainExempt(dom, cfg.ExemptDomains)
	}
	return out
}

func evaluateCLITrapIP(c *cmdContext, cfg directory.SpamTrapSettings, ip string, out map[string]any) {
	if ip == "" {
		return
	}
	if directory.IsSpamTrapIPExempt(ip, cfg.ExemptIPs) {
		out["ip_exempt"] = true
		return
	}
	if blk, blocked, bErr := c.dir.IsSpamTrapIPBlocked(ip, time.Now().UTC().Unix()); bErr == nil && blocked {
		out["ip_blocked"] = true
		out["ip_block_reason"] = blk.Reason
		out["would_action"] = directory.SpamTrapActionReject
	}
}

func evaluateCLITrapMatch(c *cmdContext, cfg directory.SpamTrapSettings, addr string, out map[string]any) {
	trap, found, tErr := c.dir.LookupActiveSpamTrap(addr)
	if tErr != nil || !found {
		return
	}
	act := trap.SMTPAction
	if act == "" {
		act = cfg.DefaultSMTPAction
	}
	out["matched_trap"] = true
	out["trap_id"] = trap.ID
	out["trap_type"] = trap.TrapType
	out["would_action"] = act
	out["would_train_bayes"] = cfg.AutoTrainBayes
}

func errBadFlag(raw string) error {
	return &badSpamTrapFlagError{flag: raw}
}

type badSpamTrapFlagError struct{ flag string }

func (e *badSpamTrapFlagError) Error() string { return "invalid or unknown flag: " + e.flag }

func parseCLIInt64CSV(raw string) ([]int64, error) {
	items := splitCLICSV(raw)
	out := make([]int64, 0, len(items))
	for i := range items {
		id, err := parsePosID64("alert-target-id", items[i])
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}
