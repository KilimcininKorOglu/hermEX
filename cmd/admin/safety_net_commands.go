package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/mta"
	"hermex/internal/relay"
)

type cliSafetyNetReplayer struct {
	dir *directory.SQLDirectory
	cfg *config.Config
}

func newSafetyNetReplayer(dir *directory.SQLDirectory, cfg *config.Config) admin.SafetyNetReplayer {
	return cliSafetyNetReplayer{dir: dir, cfg: cfg}
}

func (r cliSafetyNetReplayer) ReplayLocal(from, recipient string, body []byte, now time.Time, skipExisting bool) (bool, bool, error) {
	return mta.DeliverSafetyNetReplay(r.dir, from, recipient, body, now, skipExisting)
}

func (r cliSafetyNetReplayer) ReplayRelay(from, recipient string, body []byte, now time.Time) error {
	sp, err := relay.OpenMariaDB(r.cfg.RelayDSN())
	if err != nil {
		return err
	}
	defer closeLogged("the relay spool", sp)
	return sp.Enqueue(from, []string{recipient}, body, now)
}

var safetyNetCommands = []command{
	{
		name:    "list-safety-net",
		args:    "[--kind=local|relay|all] [--recipient=] [--sender=] [--domain=] [--message-id=] [--node=] [--since=] [--until=] [--limit=]",
		note:    "list retained post-delivery Safety Net recovery copies",
		minArgs: 1, maxArgs: 10,
		run: runListSafetyNet,
	},
	{
		name:    "safety-net-stats",
		note:    "show Safety Net entry counts, size, and timestamp span",
		minArgs: 0, maxArgs: 0,
		run: runSafetyNetStats,
	},
	{
		name:    "show-safety-net",
		args:    "<id> [--download=<path>]",
		note:    "inspect a Safety Net record, verify SHA-256 digest, or export raw .eml",
		minArgs: 2, maxArgs: 3,
		run: runShowSafetyNet,
	},
	{
		name:    "replay-safety-net",
		args:    "[--id=] [--kind=] [--recipient=] [--sender=] [--domain=] [--message-id=] [--node=] [--since=] [--until=] [--limit=] [--mode=auto|local|relay] [--skip-existing=true|false] [--dry-run]",
		note:    "replay retained Safety Net messages to local mailboxes or relay spool",
		minArgs: 1, maxArgs: 14,
		run: runReplaySafetyNet,
	},
	{
		name:    "delete-safety-net",
		args:    "<id>",
		note:    "delete one Safety Net recovery copy by id",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSafetyNet,
	},
	{
		name:    "purge-safety-net",
		args:    "[--all]",
		note:    "purge expired Safety Net records (or all records with --all)",
		minArgs: 1, maxArgs: 2,
		run: runPurgeSafetyNet,
	},
}

func init() {
	commands = append(commands, safetyNetCommands...)
}

func parseSafetyNetCLIFilter(args []string) (relay.SafetyNetFilter, error) {
	var f relay.SafetyNetFilter
	for _, a := range args {
		if err := applySafetyNetFilterArg(&f, a); err != nil {
			return relay.SafetyNetFilter{}, err
		}
	}
	return f, nil
}

var safetyNetStringFilters = map[string]func(*relay.SafetyNetFilter, string){
	"--recipient":  func(f *relay.SafetyNetFilter, v string) { f.Recipient = v },
	"--sender":     func(f *relay.SafetyNetFilter, v string) { f.EnvelopeFrom = v },
	"--domain":     func(f *relay.SafetyNetFilter, v string) { f.RecipientDomain = v },
	"--message-id": func(f *relay.SafetyNetFilter, v string) { f.MessageID = v },
}

func applySafetyNetFilterArg(f *relay.SafetyNetFilter, arg string) error {
	k, v, ok := strings.Cut(arg, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value", arg)
	}
	if set := safetyNetStringFilters[k]; set != nil {
		set(f, v)
		return nil
	}
	if k == "--kind" {
		clean, err := relay.NormalizeSafetyNetKind(v)
		if err != nil {
			return err
		}
		f.Kind = clean
		return nil
	}
	return applySafetyNetIntFilter(f, k, v)
}

func parseNonNegInt64Flag(k, v string) (int64, error) {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s=%q", k, v)
	}
	return n, nil
}

func applySafetyNetIntFilter(f *relay.SafetyNetFilter, k, v string) error {
	switch k {
	case "--node":
		n, err := parseNonNegInt64Flag(k, v)
		if err != nil {
			return err
		}
		ni := int(n)
		f.NodeID = &ni
	case "--since":
		n, err := parseNonNegInt64Flag(k, v)
		if err != nil {
			return err
		}
		f.SinceUnix = n
	case "--until":
		n, err := parseNonNegInt64Flag(k, v)
		if err != nil {
			return err
		}
		f.UntilUnix = n
	case "--limit":
		n, err := parseNonNegInt64Flag(k, v)
		if err != nil {
			return err
		}
		f.Limit = int(n)
	default:
		return fmt.Errorf("unknown safety net option %q", k)
	}
	return nil
}

func runListSafetyNet(c *cmdContext) {
	f, err := parseSafetyNetCLIFilter(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-safety-net: %v", err)
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: list-safety-net: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	items, err := sp.ListSafetyNet(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-safety-net: %v", err)
	}
	if len(items) == 0 {
		outln("no safety net records found")
		return
	}
	outf("%-6s %-6s %-5s %-28s %-10s %-6s %s\n", "ID", "KIND", "NODE", "RECIPIENT", "BYTES", "REPLAY", "SUBJECT")
	for i := range items {
		it := items[i]
		outf("%-6d %-6s %-5d %-28s %-10d %-6d %s\n", it.ID, it.Kind, it.NodeID, it.Recipient, it.SizeBytes, it.ReplayCount, it.Subject)
	}
}

func runSafetyNetStats(c *cmdContext) {
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: safety-net-stats: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	st, err := sp.SafetyNetStats(time.Now())
	if err != nil {
		log.Fatalf("hermex-admin: safety-net-stats: %v", err)
	}
	outf("total=%d local=%d relay=%d bytes=%d expired=%d oldest=%d newest=%d\n",
		st.TotalCount, st.LocalCount, st.RelayCount, st.TotalBytes, st.ExpiredRows, st.OldestUnix, st.NewestUnix)
}

func parseShowSafetyNetArgs(args []string) (int64, string, error) {
	id, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil || id <= 0 {
		return 0, "", fmt.Errorf("invalid id %q", args[1])
	}
	if len(args) != 3 {
		return id, "", nil
	}
	v, ok := strings.CutPrefix(args[2], "--download=")
	if !ok || strings.TrimSpace(v) == "" {
		return 0, "", fmt.Errorf("expected --download=<path>")
	}
	return id, v, nil
}

func runShowSafetyNet(c *cmdContext) {
	id, dlPath, err := parseShowSafetyNetArgs(c.args)
	if err != nil {
		log.Fatalf("hermex-admin: show-safety-net: %v", err)
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: show-safety-net: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	e, found, err := sp.GetSafetyNet(id, true)
	if err != nil {
		log.Fatalf("hermex-admin: show-safety-net: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-safety-net: record %d not found", id)
	}
	if dlPath != "" {
		if wErr := atomicfile.WriteFile(dlPath, e.Body, 0o600); wErr != nil {
			log.Fatalf("hermex-admin: show-safety-net: %v", wErr)
		}
		outf("saved safety net %d (%d bytes) to %s\n", e.ID, len(e.Body), dlPath)
		return
	}
	outf("id=%d kind=%s node=%d from=%s to=%s bytes=%d sha256=%s replays=%d\n",
		e.ID, e.Kind, e.NodeID, e.EnvelopeFrom, e.Recipient, e.SizeBytes, e.SHA256, e.ReplayCount)
}

type cliReplayOpts struct {
	id           int64
	mode         string
	skipExisting bool
	dryRun       bool
	filterArgs   []string
}

func parseReplayIDFlag(k, v string) (int64, error) {
	n, err := parseNonNegInt64Flag(k, v)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid --id=%q", v)
	}
	return n, nil
}

func parseReplayModeFlag(v string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(v))
	if m != "auto" && m != relay.SafetyNetKindLocal && m != relay.SafetyNetKindRelay {
		return "", fmt.Errorf("invalid --mode=%q", v)
	}
	return m, nil
}

func applyReplayCLIOption(opts *cliReplayOpts, raw string) error {
	k, v, ok := strings.Cut(raw, "=")
	if !ok {
		return fmt.Errorf("option %q must be --key=value or --dry-run", raw)
	}
	switch k {
	case "--id":
		n, err := parseReplayIDFlag(k, v)
		if err != nil {
			return err
		}
		opts.id = n
	case "--mode":
		m, err := parseReplayModeFlag(v)
		if err != nil {
			return err
		}
		opts.mode = m
	case "--skip-existing":
		opts.skipExisting = !strings.EqualFold(v, "false") && v != "0"
	default:
		opts.filterArgs = append(opts.filterArgs, raw)
	}
	return nil
}

func parseReplayCLIOpts(args []string) (cliReplayOpts, error) {
	opts := cliReplayOpts{mode: "auto", skipExisting: true}
	for _, a := range args {
		if a == "--dry-run" {
			opts.dryRun = true
			continue
		}
		if err := applyReplayCLIOption(&opts, a); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func runReplaySafetyNet(c *cmdContext) {
	opts, err := parseReplayCLIOpts(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: replay-safety-net: %v", err)
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: replay-safety-net: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	ids, err := resolveCLIReplayIDs(sp, opts)
	if err != nil {
		log.Fatalf("hermex-admin: replay-safety-net: %v", err)
	}
	replayed, skipped, failed := execCLIReplay(c, sp, ids, opts)
	outf("matched=%d replayed=%d skipped=%d failed=%d dry_run=%t\n", len(ids), replayed, skipped, failed, opts.dryRun)
}

func resolveCLIReplayIDs(sp *relay.Spool, opts cliReplayOpts) ([]int64, error) {
	if opts.id > 0 {
		return []int64{opts.id}, nil
	}
	f, err := parseSafetyNetCLIFilter(opts.filterArgs)
	if err != nil {
		return nil, err
	}
	list, err := sp.ListSafetyNet(f)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(list))
	for i := range list {
		ids = append(ids, list[i].ID)
	}
	return ids, nil
}

func replayOneCLIRecord(c *cmdContext, sp *relay.Spool, id int64, opts cliReplayOpts, now time.Time) string {
	e, found, err := sp.GetSafetyNet(id, true)
	if err != nil {
		return "failed"
	}
	if !found || opts.dryRun {
		return "skipped"
	}
	target := opts.mode
	if target == "auto" {
		target = e.Kind
	}
	if res := dispatchCLIReplay(c, sp, e, target, opts.skipExisting, now); res != "" {
		return res
	}
	if merr := sp.MarkSafetyNetReplayed(id, now); merr != nil {
		log.Printf("hermex-admin: mark replayed %d: %v", id, merr)
	}
	return "replayed"
}

func dispatchCLIReplay(c *cmdContext, sp *relay.Spool, e relay.SafetyNetEntry, target string, skipExisting bool, now time.Time) string {
	if target == relay.SafetyNetKindLocal {
		sk, unres, derr := mta.DeliverSafetyNetReplay(c.dir, e.EnvelopeFrom, e.Recipient, e.Body, now, skipExisting)
		if derr != nil || unres {
			return "failed"
		}
		if sk {
			return "skipped"
		}
		return ""
	}
	if rerr := sp.Enqueue(e.EnvelopeFrom, []string{e.Recipient}, e.Body, now); rerr != nil {
		return "failed"
	}
	return ""
}

func execCLIReplay(c *cmdContext, sp *relay.Spool, ids []int64, opts cliReplayOpts) (replayed, skipped, failed int) {
	now := time.Now()
	for _, id := range ids {
		switch replayOneCLIRecord(c, sp, id, opts, now) {
		case "replayed":
			replayed++
		case "skipped":
			skipped++
		default:
			failed++
		}
	}
	return replayed, skipped, failed
}

func runDeleteSafetyNet(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-safety-net: invalid id %q", c.args[1])
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: delete-safety-net: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	deleted, err := sp.DeleteSafetyNet(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-safety-net: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-safety-net: record %d not found", id)
	}
	outf("deleted safety net record %d\n", id)
}

func runPurgeSafetyNet(c *cmdContext) {
	all := len(c.args) == 2 && c.args[1] == "--all"
	if len(c.args) == 2 && !all {
		log.Fatalf("hermex-admin: purge-safety-net: unknown option %q", c.args[1])
	}
	sp, err := relay.OpenMariaDB(c.cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-admin: purge-safety-net: open spool: %v", err)
	}
	defer closeLogged("the relay spool", sp)
	var deleted int64
	if all {
		deleted, err = sp.PurgeAllSafetyNet()
	} else {
		deleted, err = sp.PurgeExpiredSafetyNet(time.Now())
	}
	if err != nil {
		log.Fatalf("hermex-admin: purge-safety-net: %v", err)
	}
	outf("purged %d safety net records (all=%t)\n", deleted, all)
}
