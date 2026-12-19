package main

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/zap"
)

var zapCommands = []command{
	{
		name:    "zap-run",
		args:    "[options]...",
		note:    "run a Zero-Hour Auto Purge job (--action=quarantine|soft_delete|move_to_junk, --scope=all|org|domain|mailbox, --domain-id=N, --org-id=N, --mailbox=ADDR, --message-id=ID, --sender=S, --url=U, --attachment-sha256=H, --message-sha256=H, --use-clamav, --lookback-hours=N, --include-deleted, --dry-run, --reason=TEXT, --json)",
		minArgs: 1,
		maxArgs: 0,
		run:     runZAPCommand,
	},
	{
		name:    "zap-jobs",
		args:    "[options]...",
		note:    "list Zero-Hour Auto Purge jobs (--status=S, --limit=N, --offset=N, --json)",
		minArgs: 1,
		maxArgs: 0,
		run:     runZAPJobsList,
	},
	{
		name:    "show-zap-job",
		args:    "<id> [--json]",
		note:    "show one Zero-Hour Auto Purge job summary and matched items",
		minArgs: 2,
		maxArgs: 3,
		run:     runShowZAPJob,
	},
	{
		name:    "zap-rollback",
		args:    "<job-id> [--item-id=ID]",
		note:    "rollback a purged Zero-Hour Auto Purge job or a single item",
		minArgs: 2,
		maxArgs: 3,
		run:     runZAPRollback,
	},
	{
		name:    "zap-settings",
		args:    "[--json]",
		note:    "show global Zero-Hour Auto Purge settings",
		minArgs: 1,
		maxArgs: 2,
		run:     runGetZAPSettings,
	},
	{
		name:    "set-zap-settings",
		args:    "[options]...",
		note:    "update global Zero-Hour Auto Purge settings (--enabled=true|false, --auto-clamav=true|false, --default-action=A, --lookback-hours=N, --poll-interval-seconds=N)",
		minArgs: 1,
		maxArgs: 0,
		run:     runSetZAPSettings,
	},
	{
		name:    "zap-clamav-scan",
		args:    "[--lookback-hours=N] [--dry-run] [--json]",
		note:    "trigger an on-demand ClamAV post-delivery ZAP scan across all mailboxes",
		minArgs: 1,
		maxArgs: 4,
		run:     runZAPClamAVScan,
	},
}

func init() {
	commands = append(commands, zapCommands...)
}

type zapRunCLIOpts struct {
	req    zap.RunRequest
	asJSON bool
}

func parseZAPRunArgs(args []string) (zapRunCLIOpts, error) {
	opts := zapRunCLIOpts{
		req: zap.RunRequest{
			TriggerType: directory.ZAPTriggerManual,
			Action:      directory.ZAPActionQuarantine,
			ScopeType:   directory.ZAPScopeAll,
			RequestedBy: "cli",
		},
	}
	for i := range args {
		if err := applyZAPRunFlag(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	if !opts.req.Criteria.HasPredicate() {
		return opts, fmt.Errorf("at least one match flag (--message-id=, --sender=, --url=, --attachment-sha256=, --message-sha256=, or --use-clamav) is required")
	}
	return opts, nil
}

func applyZAPRunFlag(opts *zapRunCLIOpts, arg string) error {
	if applyZAPRunBoolFlag(opts, arg) {
		return nil
	}
	if applyZAPRunStringFlag(opts, arg) {
		return nil
	}
	return applyZAPRunIntFlag(opts, arg)
}

func applyZAPRunBoolFlag(opts *zapRunCLIOpts, arg string) bool {
	switch arg {
	case "--json":
		opts.asJSON = true
	case "--dry-run":
		opts.req.DryRun = true
	case "--use-clamav":
		opts.req.Criteria.UseClamAV = true
	case "--include-deleted":
		opts.req.Criteria.IncludeDeleted = true
	default:
		return false
	}
	return true
}

func applyZAPRunStringFlag(opts *zapRunCLIOpts, arg string) bool {
	if v, ok := strings.CutPrefix(arg, "--action="); ok {
		opts.req.Action = strings.TrimSpace(v)
		return true
	}
	if v, ok := strings.CutPrefix(arg, "--scope="); ok {
		opts.req.ScopeType = strings.TrimSpace(v)
		return true
	}
	if v, ok := strings.CutPrefix(arg, "--mailbox="); ok {
		opts.req.ScopeMailbox = strings.TrimSpace(v)
		return true
	}
	if v, ok := strings.CutPrefix(arg, "--reason="); ok {
		opts.req.Reason = strings.TrimSpace(v)
		return true
	}
	return applyZAPRunSliceFlag(&opts.req.Criteria, arg)
}

func applyZAPRunSliceFlag(c *directory.ZAPCriteria, arg string) bool {
	bindings := []struct {
		prefix string
		dst    *[]string
	}{
		{"--message-id=", &c.MessageIDs},
		{"--sender=", &c.Senders},
		{"--url=", &c.URLs},
		{"--attachment-sha256=", &c.AttachmentSHA},
		{"--message-sha256=", &c.MessageSHA256},
	}
	for i := range bindings {
		if v, ok := strings.CutPrefix(arg, bindings[i].prefix); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				*bindings[i].dst = append(*bindings[i].dst, trimmed)
			}
			return true
		}
	}
	return false
}

func parsePositiveInt64Flag(name, raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid %s %q", name, raw)
	}
	return id, nil
}

func applyZAPRunIntFlag(opts *zapRunCLIOpts, arg string) error {
	if v, ok := strings.CutPrefix(arg, "--domain-id="); ok {
		id, err := parsePositiveInt64Flag("--domain-id", v)
		if err != nil {
			return err
		}
		opts.req.ScopeDomainID = id
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--org-id="); ok {
		id, err := parsePositiveInt64Flag("--org-id", v)
		if err != nil {
			return err
		}
		opts.req.ScopeOrgID = id
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--lookback-hours="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 || n > directory.MaxZAPLookbackHours {
			return fmt.Errorf("invalid --lookback-hours %q (want 0..%d)", v, directory.MaxZAPLookbackHours)
		}
		opts.req.Criteria.LookbackHours = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

type zapJobsCLIOpts struct {
	filter directory.ZAPJobFilter
	asJSON bool
}

func parseZAPJobsArgs(args []string) (zapJobsCLIOpts, error) {
	opts := zapJobsCLIOpts{filter: directory.ZAPJobFilter{AllScopes: true, Limit: 50}}
	for i := range args {
		if err := applyZAPJobsFlag(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyZAPJobsFlag(opts *zapJobsCLIOpts, arg string) error {
	if arg == "--json" {
		opts.asJSON = true
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--status="); ok {
		opts.filter.Status = strings.TrimSpace(v)
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--limit="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > 500 {
			return fmt.Errorf("invalid --limit %q (want 1..500)", v)
		}
		opts.filter.Limit = n
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--offset="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid --offset %q (want >= 0)", v)
		}
		opts.filter.Offset = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyZAPSettingsFlag(cur *directory.ZAPSettings, arg string) error {
	if v, ok := strings.CutPrefix(arg, "--enabled="); ok {
		b, err := parseSCIMTokenStatus(v)
		if err != nil {
			return fmt.Errorf("--enabled must be true or false")
		}
		cur.Enabled = b
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--auto-clamav="); ok {
		b, err := parseSCIMTokenStatus(v)
		if err != nil {
			return fmt.Errorf("--auto-clamav must be true or false")
		}
		cur.AutoClamAVEnabled = b
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--default-action="); ok {
		act := strings.TrimSpace(v)
		if !directory.ValidZAPAction(act) {
			return fmt.Errorf("invalid --default-action %q", act)
		}
		cur.DefaultAction = act
		return nil
	}
	return applyZAPSettingsIntFlag(cur, arg)
}

func applyZAPSettingsIntFlag(cur *directory.ZAPSettings, arg string) error {
	if v, ok := strings.CutPrefix(arg, "--lookback-hours="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < directory.MinZAPLookbackHours || n > directory.MaxZAPLookbackHours {
			return fmt.Errorf("--lookback-hours must be between %d and %d", directory.MinZAPLookbackHours, directory.MaxZAPLookbackHours)
		}
		cur.LookbackHours = n
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--poll-interval-seconds="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < directory.MinZAPPollIntervalSeconds || n > directory.MaxZAPPollIntervalSeconds {
			return fmt.Errorf("--poll-interval-seconds must be between %d and %d", directory.MinZAPPollIntervalSeconds, directory.MaxZAPPollIntervalSeconds)
		}
		cur.PollIntervalSeconds = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseZAPClamAVScanArgs(args []string) (lookback int, dryRun, asJSON bool, err error) {
	for i := range args {
		a := args[i]
		if a == "--dry-run" {
			dryRun = true
			continue
		}
		if a == "--json" {
			asJSON = true
			continue
		}
		if v, ok := strings.CutPrefix(a, "--lookback-hours="); ok {
			n, pErr := strconv.Atoi(strings.TrimSpace(v))
			if pErr != nil || n < 1 || n > directory.MaxZAPLookbackHours {
				return 0, false, false, fmt.Errorf("invalid --lookback-hours %q (want 1..%d)", v, directory.MaxZAPLookbackHours)
			}
			lookback = n
			continue
		}
		return 0, false, false, fmt.Errorf("unknown option %q", a)
	}
	return lookback, dryRun, asJSON, nil
}

func newCLIZAPManager(c *cmdContext) *zap.Manager {
	return zap.NewManager(c.dir, c.cfg, c.bridge, c.cfg.NodeIDValue(), nil)
}

func runZAPCommand(c *cmdContext) {
	opts, err := parseZAPRunArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: zap-run: %v", err)
	}
	mgr := newCLIZAPManager(c)
	job, items, rErr := mgr.RunJob(context.Background(), opts.req)
	if rErr != nil {
		log.Fatalf("hermex-admin: zap-run: %v", rErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(map[string]any{"job": job, "items": items}); jErr != nil {
			log.Fatalf("hermex-admin: zap-run: %v", jErr)
		}
		return
	}
	outf("zap job #%d status=%s action=%s dry_run=%t mailboxes=%d scanned=%d matched=%d purged=%d failed=%d\n",
		job.ID, job.Status, job.Action, job.DryRun, job.MailboxesScan, job.MessagesScan, job.MessagesMatched, job.MessagesPurged, job.MessagesFailed)
}

func runZAPJobsList(c *cmdContext) {
	opts, err := parseZAPJobsArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: zap-jobs: %v", err)
	}
	jobs, lErr := c.dir.ListZAPJobs(opts.filter)
	if lErr != nil {
		log.Fatalf("hermex-admin: zap-jobs: %v", lErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(map[string]any{"jobs": jobs}); jErr != nil {
			log.Fatalf("hermex-admin: zap-jobs: %v", jErr)
		}
		return
	}
	outf("%-6s %-20s %-15s %-12s %-8s %-11s %s\n", "ID", "STARTED_UTC", "TRIGGER", "ACTION", "SCOPE", "STATUS", "BOX/SCAN/MATCH/PURGE/FAIL/RB")
	for i := range jobs {
		j := jobs[i]
		ts := time.Unix(j.StartedAt, 0).UTC().Format("2006-01-02 15:04:05")
		outf("%-6d %-20s %-15s %-12s %-8s %-11s %d/%d/%d/%d/%d/%d\n",
			j.ID, ts, j.TriggerType, j.Action, j.ScopeType, j.Status,
			j.MailboxesScan, j.MessagesScan, j.MessagesMatched, j.MessagesPurged, j.MessagesFailed, j.RolledBackCount)
	}
}

func runShowZAPJob(c *cmdContext) {
	id := mustParsePositiveID("show-zap-job", c.args[1])
	asJSON := false
	if len(c.args) == 3 {
		if c.args[2] != "--json" {
			log.Fatalf("hermex-admin: show-zap-job: unknown option %q", c.args[2])
		}
		asJSON = true
	}
	job, found, err := c.dir.GetZAPJob(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-zap-job: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-zap-job: job %d not found", id)
	}
	items, iErr := c.dir.ListZAPJobItems(id)
	if iErr != nil {
		log.Fatalf("hermex-admin: show-zap-job: %v", iErr)
	}
	if asJSON {
		if jErr := writeTraceJSON(map[string]any{"job": job, "items": items}); jErr != nil {
			log.Fatalf("hermex-admin: show-zap-job: %v", jErr)
		}
		return
	}
	outf("Job #%d status=%s trigger=%s action=%s dry_run=%t scope=%s\n", job.ID, job.Status, job.TriggerType, job.Action, job.DryRun, job.ScopeType)
	outf("Counts: mailboxes=%d scanned=%d matched=%d purged=%d failed=%d rolled_back=%d\n",
		job.MailboxesScan, job.MessagesScan, job.MessagesMatched, job.MessagesPurged, job.MessagesFailed, job.RolledBackCount)
	for i := range items {
		it := items[i]
		outf("  item=%d mailbox=%s folder=%q status=%s reason=%s qid=%d subject=%q\n",
			it.ID, it.Mailbox, it.OrigFolderPath, it.Status, it.MatchReason, it.QuarantineID, it.Subject)
	}
}

func runZAPRollback(c *cmdContext) {
	jobID := mustParsePositiveID("zap-rollback", c.args[1])
	var itemID int64
	if len(c.args) == 3 {
		v, ok := strings.CutPrefix(c.args[2], "--item-id=")
		if !ok {
			log.Fatalf("hermex-admin: zap-rollback: unknown option %q", c.args[2])
		}
		itemID = mustParsePositiveID("zap-rollback", v)
	}
	mgr := newCLIZAPManager(c)
	job, restored, err := mgr.RollbackJob(context.Background(), jobID, itemID, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: zap-rollback: %v", err)
	}
	outf("zap job #%d rolled back: restored=%d status=%s total_rolled_back=%d\n", job.ID, restored, job.Status, job.RolledBackCount)
}

func runGetZAPSettings(c *cmdContext) {
	asJSON := false
	if len(c.args) == 2 {
		if c.args[1] != "--json" {
			log.Fatalf("hermex-admin: zap-settings: unknown option %q", c.args[1])
		}
		asJSON = true
	}
	st, err := c.dir.GetZAPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: zap-settings: %v", err)
	}
	if asJSON {
		if jErr := writeTraceJSON(st); jErr != nil {
			log.Fatalf("hermex-admin: zap-settings: %v", jErr)
		}
		return
	}
	outf("enabled=%t auto_clamav=%t default_action=%s lookback_hours=%d poll_interval_seconds=%d last_clamav_version=%q\n",
		st.Enabled, st.AutoClamAVEnabled, st.DefaultAction, st.LookbackHours, st.PollIntervalSeconds, st.LastClamAVVersion)
}

func runSetZAPSettings(c *cmdContext) {
	st, err := c.dir.GetZAPSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-zap-settings: %v", err)
	}
	for i := range c.args[1:] {
		if fErr := applyZAPSettingsFlag(&st, c.args[1+i]); fErr != nil {
			log.Fatalf("hermex-admin: set-zap-settings: %v", fErr)
		}
	}
	if sErr := c.dir.SetZAPSettings(st); sErr != nil {
		log.Fatalf("hermex-admin: set-zap-settings: %v", sErr)
	}
	outf("zap settings saved: enabled=%t auto_clamav=%t default_action=%s lookback_hours=%d poll_interval_seconds=%d\n",
		st.Enabled, st.AutoClamAVEnabled, st.DefaultAction, st.LookbackHours, st.PollIntervalSeconds)
}

func runZAPClamAVScan(c *cmdContext) {
	lookback, dryRun, asJSON, err := parseZAPClamAVScanArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: zap-clamav-scan: %v", err)
	}
	mgr := newCLIZAPManager(c)
	job, items, rErr := mgr.TriggerClamAVScan(context.Background(), "cli", lookback, dryRun)
	if rErr != nil {
		log.Fatalf("hermex-admin: zap-clamav-scan: %v", rErr)
	}
	if asJSON {
		if jErr := writeTraceJSON(map[string]any{"job": job, "items": items}); jErr != nil {
			log.Fatalf("hermex-admin: zap-clamav-scan: %v", jErr)
		}
		return
	}
	outf("zap clamav job #%d status=%s dry_run=%t scanned=%d matched=%d purged=%d failed=%d\n",
		job.ID, job.Status, job.DryRun, job.MessagesScan, job.MessagesMatched, job.MessagesPurged, job.MessagesFailed)
}
