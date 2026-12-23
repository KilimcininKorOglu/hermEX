package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var verpCommands = []command{
	{name: "show-verp-settings", args: "", note: "show VERP bounce hygiene settings", minArgs: 0, maxArgs: 0, run: runShowVERPSettings},
	{name: "set-verp-settings", args: "[--enabled=bool] [--threshold=N] [--window-days=N] [--token-ttl-days=N] [--default-action=mute|remove|report_only] [--notify-list-owner=bool] [--suppress-mail-merge=bool] [--event-retention-days=N]", note: "update VERP bounce hygiene settings", minArgs: 1, maxArgs: 9, run: runSetVERPSettings},
	{name: "list-verp-events", args: "[--source-type=mlist|mail_merge] [--source-addr=ADDR] [--recipient=ADDR] [--limit=N]", note: "list recorded VERP bounce events", minArgs: 1, maxArgs: 5, run: runListVERPEvents},
	{name: "list-verp-members", args: "[--source-type=mlist|mail_merge] [--source-addr=ADDR] [--muted-only=bool] [--limit=N]", note: "list tracked VERP member states", minArgs: 1, maxArgs: 5, run: runListVERPMembers},
	{name: "mute-verp-member", args: "<mlist|mail_merge> <source-addr> <recipient> [--muted=bool]", note: "mute or unmute a recipient for a VERP source", minArgs: 4, maxArgs: 5, run: runMuteVERPMember},
	{name: "reset-verp-member", args: "<mlist|mail_merge> <source-addr> <recipient>", note: "reset rolling bounce count and mute state for a recipient", minArgs: 4, maxArgs: 4, run: runResetVERPMember},
	{name: "prune-verp", args: "", note: "prune expired VERP tokens and old bounce events", minArgs: 0, maxArgs: 0, run: runPruneVERP},
}

func init() {
	commands = append(commands, verpCommands...)
}

func runShowVERPSettings(c *cmdContext) {
	cfg, _, err := c.dir.GetVERPBounceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-verp-settings: %v", err)
	}
	printJSONCLI("show-verp-settings", cfg)
}

func runSetVERPSettings(c *cmdContext) {
	cfg, _, err := c.dir.GetVERPBounceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-verp-settings: %v", err)
	}
	for _, arg := range c.args[1:] {
		if err := applyVERPSettingFlag(arg, &cfg); err != nil {
			log.Fatalf("hermex-admin: set-verp-settings: %v", err)
		}
	}
	if err := c.dir.SetVERPBounceSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-verp-settings: %v", err)
	}
	updated, _, err := c.dir.GetVERPBounceSettings()
	if err != nil {
		printJSONCLI("set-verp-settings", cfg)
		return
	}
	printJSONCLI("set-verp-settings", updated)
}

func applyVERPSettingFlag(arg string, cfg *directory.VERPBounceSettings) error {
	key, val, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("expected --key=value, got %q", arg)
	}
	if key == "--default-action" {
		cfg.DefaultAction = strings.TrimSpace(val)
		return nil
	}
	if bErr, handled := applyVERPBoolFlag(key, val, cfg); handled {
		return bErr
	}
	if iErr, handled := applyVERPIntFlag(key, val, cfg); handled {
		return iErr
	}
	return fmt.Errorf("unknown flag %q", key)
}

func applyVERPBoolFlag(key, val string, cfg *directory.VERPBounceSettings) (error, bool) {
	switch key {
	case "--enabled", "--notify-list-owner", "--suppress-mail-merge":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val), true
		}
		assignVERPBool(key, b, cfg)
		return nil, true
	default:
		return nil, false
	}
}

func assignVERPBool(key string, b bool, cfg *directory.VERPBounceSettings) {
	switch key {
	case "--enabled":
		cfg.Enabled = b
	case "--notify-list-owner":
		cfg.NotifyListOwner = b
	case "--suppress-mail-merge":
		cfg.SuppressMailMerge = b
	}
}

func applyVERPIntFlag(key, val string, cfg *directory.VERPBounceSettings) (error, bool) {
	switch key {
	case "--threshold", "--window-days", "--token-ttl-days", "--event-retention-days":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid int for %s: %q", key, val), true
		}
		assignVERPInt(key, n, cfg)
		return nil, true
	default:
		return nil, false
	}
}

func assignVERPInt(key string, n int, cfg *directory.VERPBounceSettings) {
	switch key {
	case "--threshold":
		cfg.HardBounceThreshold = n
	case "--window-days":
		cfg.WindowDays = n
	case "--token-ttl-days":
		cfg.TokenTTLDays = n
	case "--event-retention-days":
		cfg.EventRetentionDays = n
	}
}

type verpListFilter struct {
	sourceType string
	sourceAddr string
	recipient  string
	mutedOnly  bool
	limit      int
}

func parseVERPListFlags(args []string) (verpListFilter, error) {
	f := verpListFilter{limit: 100}
	for _, arg := range args {
		key, val, ok := strings.Cut(arg, "=")
		if !ok {
			return f, fmt.Errorf("expected --key=value, got %q", arg)
		}
		if err := applyVERPListFlag(key, val, &f); err != nil {
			return f, err
		}
	}
	return f, nil
}

func applyVERPListFlag(key, val string, f *verpListFilter) error {
	switch key {
	case "--source-type":
		f.sourceType = strings.TrimSpace(val)
	case "--source-addr":
		f.sourceAddr = strings.TrimSpace(val)
	case "--recipient":
		f.recipient = strings.TrimSpace(val)
	case "--muted-only":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("invalid bool for %s: %q", key, val)
		}
		f.mutedOnly = b
	case "--limit":
		n, err := strconv.Atoi(val)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid limit: %q", val)
		}
		f.limit = n
	default:
		return fmt.Errorf("unknown flag %q", key)
	}
	return nil
}

func runListVERPEvents(c *cmdContext) {
	f, err := parseVERPListFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-verp-events: %v", err)
	}
	items, err := c.dir.ListVERPBounceEvents(f.sourceType, f.sourceAddr, f.recipient, f.limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-verp-events: %v", err)
	}
	if items == nil {
		items = []directory.VERPBounceEvent{}
	}
	printJSONCLI("list-verp-events", map[string]any{"events": items})
}

func runListVERPMembers(c *cmdContext) {
	f, err := parseVERPListFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-verp-members: %v", err)
	}
	items, err := c.dir.ListVERPMemberStates(f.sourceType, f.sourceAddr, f.mutedOnly, f.limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-verp-members: %v", err)
	}
	if items == nil {
		items = []directory.VERPMemberState{}
	}
	printJSONCLI("list-verp-members", map[string]any{"members": items})
}

func runMuteVERPMember(c *cmdContext) {
	muted := true
	if len(c.args) > 4 {
		key, val, ok := strings.Cut(c.args[4], "=")
		if !ok || key != "--muted" {
			log.Fatalf("hermex-admin: mute-verp-member: expected --muted=bool, got %q", c.args[4])
		}
		b, err := strconv.ParseBool(val)
		if err != nil {
			log.Fatalf("hermex-admin: mute-verp-member: invalid bool %q", val)
		}
		muted = b
	}
	if _, err := c.dir.SetVERPMemberMuted(c.args[1], c.args[2], c.args[3], muted, time.Now().UTC().Unix()); err != nil {
		log.Fatalf("hermex-admin: mute-verp-member: %v", err)
	}
	printJSONCLI("mute-verp-member", map[string]any{"updated": true, "source_type": c.args[1], "source_addr": c.args[2], "recipient": c.args[3], "muted": muted})
}

func runResetVERPMember(c *cmdContext) {
	reset, err := c.dir.ResetVERPMemberState(c.args[1], c.args[2], c.args[3], time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: reset-verp-member: %v", err)
	}
	printJSONCLI("reset-verp-member", map[string]any{"reset": reset})
}

func runPruneVERP(c *cmdContext) {
	cfg, _, err := c.dir.GetVERPBounceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: prune-verp: %v", err)
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(cfg.EventRetentionDays) * 24 * time.Hour).Unix()
	envCount, evCount, err := c.dir.PruneVERPData(now.Unix(), cutoff)
	if err != nil {
		log.Fatalf("hermex-admin: prune-verp: %v", err)
	}
	printJSONCLI("prune-verp", map[string]any{"pruned_envelopes": envCount, "pruned_events": evCount})
}
