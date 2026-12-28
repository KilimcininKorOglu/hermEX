package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/observability"
)

var messageTraceCommands = []command{
	{
		name:    "message-trace",
		args:    "[options]...",
		note:    "search end-to-end message traces (--otel-trace-id=, --traceparent=, --sender=, --recipient=, --message-id=, --status=, --direction=, --source=, --since=, --until=, --q=, --limit=, --offset=, --json)",
		minArgs: 1,
		maxArgs: 0,
		run:     runMessageTraceList,
	},
	{
		name:    "show-message-trace",
		args:    "<trace-id> [--json]",
		note:    "show one message trace summary and ordered delivery timeline",
		minArgs: 2,
		maxArgs: 3,
		run:     runShowMessageTrace,
	},
	{
		name:    "message-trace-settings",
		args:    "[--json]",
		note:    "show global message trace capture and retention settings",
		minArgs: 1,
		maxArgs: 2,
		run:     runGetMessageTraceSettings,
	},
	{
		name:    "set-message-trace-settings",
		args:    "--enabled=true|false --retention-days=N",
		note:    "update global message trace capture toggle and retention window in days",
		minArgs: 3,
		maxArgs: 3,
		run:     runSetMessageTraceSettings,
	},
	{
		name:    "prune-message-trace",
		args:    "[--older-than-days=N]",
		note:    "delete message traces older than retention days (or N days)",
		minArgs: 1,
		maxArgs: 2,
		run:     runPruneMessageTrace,
	},
}

func init() {
	commands = append(commands, messageTraceCommands...)
}

type messageTraceListOpts struct {
	filter directory.MessageTraceFilter
	asJSON bool
}

func parseMessageTraceCLITime(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	if ts, err := time.Parse("2006-01-02", trimmed); err == nil {
		return ts.UTC().Unix(), nil
	}
	return parseAuditCLITime(trimmed)
}

func parseMessageTraceListArgs(args []string) (messageTraceListOpts, error) {
	opts := messageTraceListOpts{
		filter: directory.MessageTraceFilter{AllScopes: true, Limit: 50},
	}
	for i := range args {
		if err := applyMessageTraceFlag(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyMessageTraceFlag(opts *messageTraceListOpts, arg string) error {
	if arg == "--json" {
		opts.asJSON = true
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--traceparent="); ok {
		parsed := observability.ParseTraceparentTraceID(strings.TrimSpace(val))
		if parsed == "" {
			return fmt.Errorf("invalid --traceparent %q", val)
		}
		opts.filter.OTelTraceID = parsed
		return nil
	}
	if applyMessageTraceStringFlag(arg, &opts.filter) {
		return nil
	}
	if handled, err := applyMessageTraceTimeFlag(arg, &opts.filter); handled {
		return err
	}
	return applyMessageTracePagingFlag(arg, &opts.filter)
}

func applyMessageTraceStringFlag(arg string, f *directory.MessageTraceFilter) bool {
	bindings := []struct {
		prefix string
		dst    *string
	}{
		{"--otel-trace-id=", &f.OTelTraceID},
		{"--sender=", &f.Sender},
		{"--recipient=", &f.Recipient},
		{"--message-id=", &f.MessageID},
		{"--status=", &f.Status},
		{"--direction=", &f.Direction},
		{"--source=", &f.Source},
		{"--q=", &f.Query},
	}
	for i := range bindings {
		if val, ok := strings.CutPrefix(arg, bindings[i].prefix); ok {
			*bindings[i].dst = strings.TrimSpace(val)
			return true
		}
	}
	return false
}

func applyMessageTraceTimeFlag(arg string, f *directory.MessageTraceFilter) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--since="); ok {
		ts, err := parseMessageTraceCLITime(val)
		if err != nil {
			return true, fmt.Errorf("invalid --since: %w", err)
		}
		f.Since = ts
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--until="); ok {
		ts, err := parseMessageTraceCLITime(val)
		if err != nil {
			return true, fmt.Errorf("invalid --until: %w", err)
		}
		f.Until = ts
		return true, nil
	}
	return false, nil
}

func applyMessageTracePagingFlag(arg string, f *directory.MessageTraceFilter) error {
	if val, ok := strings.CutPrefix(arg, "--limit="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 1 || n > 1000 {
			return fmt.Errorf("invalid --limit %q (want 1..1000)", val)
		}
		f.Limit = n
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--offset="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 {
			return fmt.Errorf("invalid --offset %q (want >= 0)", val)
		}
		f.Offset = n
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseSetMessageTraceSettingsArgs(args []string) (directory.MessageTraceSettings, error) {
	var out directory.MessageTraceSettings
	var hasEnabled, hasDays bool
	for i := range args {
		if err := applyMessageTraceSettingsFlag(args[i], &out, &hasEnabled, &hasDays); err != nil {
			return out, err
		}
	}
	if !hasEnabled || !hasDays {
		return out, fmt.Errorf("both --enabled= and --retention-days= are required")
	}
	return out, nil
}

func applyMessageTraceSettingsFlag(arg string, out *directory.MessageTraceSettings, hasEnabled, hasDays *bool) error {
	if val, ok := strings.CutPrefix(arg, "--enabled="); ok {
		en, err := parseSCIMTokenStatus(val)
		if err != nil {
			return fmt.Errorf("--enabled must be true or false")
		}
		out.Enabled = en
		*hasEnabled = true
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--retention-days="); ok {
		days, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || days < directory.MinMessageTraceRetentionDays || days > directory.MaxMessageTraceRetentionDays {
			return fmt.Errorf("--retention-days must be between %d and %d", directory.MinMessageTraceRetentionDays, directory.MaxMessageTraceRetentionDays)
		}
		out.RetentionDays = days
		*hasDays = true
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parsePruneMessageTraceDays(args []string) (int, error) {
	if len(args) == 0 {
		return 0, nil
	}
	val, ok := strings.CutPrefix(args[0], "--older-than-days=")
	if !ok {
		return 0, fmt.Errorf("unknown option %q", args[0])
	}
	days, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || days < directory.MinMessageTraceRetentionDays || days > directory.MaxMessageTraceRetentionDays {
		return 0, fmt.Errorf("--older-than-days must be between %d and %d", directory.MinMessageTraceRetentionDays, directory.MaxMessageTraceRetentionDays)
	}
	return days, nil
}

func writeTraceJSON(v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	outf("%s\n", string(raw))
	return nil
}

func runMessageTraceList(c *cmdContext) {
	opts, err := parseMessageTraceListArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: message-trace: %v", err)
	}
	items, total, lErr := c.dir.ListMessageTraces(opts.filter)
	if lErr != nil {
		log.Fatalf("hermex-admin: message-trace: %v", lErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(map[string]any{"traces": items, "total": total}); jErr != nil {
			log.Fatalf("hermex-admin: message-trace: %v", jErr)
		}
		return
	}
	outf("Total: %d\n", total)
	outf("%-36s %-20s %-9s %-10s %-24s %-24s %-12s %s\n", "TRACE_ID", "STARTED_UTC", "DIR", "SOURCE", "SENDER", "RECIPIENT", "STATUS", "SUBJECT")
	for i := range items {
		t := items[i]
		ts := time.Unix(t.StartedAt, 0).UTC().Format("2006-01-02 15:04:05")
		outf("%-36s %-20s %-9s %-10s %-24s %-24s %-12s %s\n",
			t.TraceID, ts, t.Direction, t.Source, t.Sender, t.Recipient, t.Status, t.Subject)
	}
}

func runShowMessageTrace(c *cmdContext) {
	tid := strings.TrimSpace(c.args[1])
	asJSON := false
	if len(c.args) == 3 {
		if c.args[2] != "--json" {
			log.Fatalf("hermex-admin: show-message-trace: unknown option %q", c.args[2])
		}
		asJSON = true
	}
	det, found, err := c.dir.GetMessageTrace(tid)
	if err != nil {
		log.Fatalf("hermex-admin: show-message-trace: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-message-trace: trace %q not found", tid)
	}
	if asJSON {
		if jErr := writeTraceJSON(det); jErr != nil {
			log.Fatalf("hermex-admin: show-message-trace: %v", jErr)
		}
		return
	}
	t := det.Trace
	outf("Trace ID:   %s\nOTel Trace: %s\nTraceparent:%s\nMessage-ID: %s\nDirection:  %s (%s)\nSender:     %s\nRecipient:  %s\nSubject:    %s\nTLS:        %s %s\nSpam/AV:    %s (%d) / %s\nStatus:     %s %s\n",
		t.TraceID, t.OTelTraceID, t.Traceparent, t.MessageID, t.Direction, t.Source, t.Sender, t.Recipient, t.Subject,
		t.TLSVersion, t.TLSCipher, t.SpamVerdict, t.SpamScore, t.AVVerdict, t.Status, t.StatusDetail)
	outf("\n%-4s %-20s %-16s %-16s %-16s %-12s %-4s %-8s %s\n", "SEQ", "OCCURRED_UTC", "SPAN_ID", "PARENT_SPAN_ID", "STAGE", "STATUS", "NODE", "CODE", "SUMMARY")
	for i := range det.Events {
		ev := det.Events[i]
		ts := time.Unix(ev.OccurredAt, 0).UTC().Format("2006-01-02 15:04:05")
		outf("%-4d %-20s %-16s %-16s %-16s %-12s %-4d %-8d %s\n", ev.Seq, ts, ev.SpanID, ev.ParentSpanID, ev.Stage, ev.Status, ev.NodeID, ev.SMTPCode, ev.Summary)
	}
}

func runGetMessageTraceSettings(c *cmdContext) {
	asJSON := false
	if len(c.args) == 2 {
		if c.args[1] != "--json" {
			log.Fatalf("hermex-admin: message-trace-settings: unknown option %q", c.args[1])
		}
		asJSON = true
	}
	st, err := c.dir.GetMessageTraceSettings()
	if err != nil {
		log.Fatalf("hermex-admin: message-trace-settings: %v", err)
	}
	if asJSON {
		if jErr := writeTraceJSON(st); jErr != nil {
			log.Fatalf("hermex-admin: message-trace-settings: %v", jErr)
		}
		return
	}
	outf("enabled=%t retention_days=%d updated_at=%d\n", st.Enabled, st.RetentionDays, st.UpdatedAt)
}

func runSetMessageTraceSettings(c *cmdContext) {
	st, err := parseSetMessageTraceSettingsArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-message-trace-settings: %v", err)
	}
	if sErr := c.dir.SetMessageTraceSettings(st); sErr != nil {
		log.Fatalf("hermex-admin: set-message-trace-settings: %v", sErr)
	}
	outf("message trace settings saved: enabled=%t retention_days=%d\n", st.Enabled, st.RetentionDays)
}

func runPruneMessageTrace(c *cmdContext) {
	days, err := parsePruneMessageTraceDays(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: prune-message-trace: %v", err)
	}
	if days == 0 {
		st, gErr := c.dir.GetMessageTraceSettings()
		if gErr != nil {
			log.Fatalf("hermex-admin: prune-message-trace: %v", gErr)
		}
		days = st.RetentionDays
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	deleted, pErr := c.dir.PruneMessageTraces(cutoff)
	if pErr != nil {
		log.Fatalf("hermex-admin: prune-message-trace: %v", pErr)
	}
	outf("pruned %d message trace(s) older than %d day(s)\n", deleted, days)
}
