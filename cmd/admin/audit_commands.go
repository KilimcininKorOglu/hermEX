package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/siem"
)

var auditCommands = []command{
	{
		name:    "audit-list",
		args:    "[options]...",
		note:    "query the tamper-evident audit trail (--source=, --category=, --action=, --actor=, --target=, --token-id=, --session-id=, --correlation-id=, --ip=, --from=, --to=, --q=, --limit=, --offset=, --json)",
		minArgs: 1, maxArgs: 0,
		run: runAuditList,
	},
	{
		name:    "audit-export",
		args:    "[options]...",
		note:    "export audit events as json, ndjson, csv, cef, or leef (--format=json|ndjson|csv|cef|leef, --output=PATH, plus audit-list filters)",
		minArgs: 1, maxArgs: 0,
		run: runAuditExport,
	},
	{
		name:    "audit-verify",
		args:    "",
		note:    "verify the SHA-256 hash chain over audit_events",
		minArgs: 0, maxArgs: 0,
		run: runAuditVerify,
	},
	{
		name:    "set-audit-retention",
		args:    "[days]",
		note:    "get or set audit trail retention in days (0 disables automatic pruning)",
		minArgs: 1, maxArgs: 2,
		run: runSetAuditRetention,
	},
}

func init() {
	commands = append(commands, auditCommands...)
}

type auditCLIOpts struct {
	format string
	output string
	asJSON bool
}

func defaultAuditCLIOpts() auditCLIOpts {
	return auditCLIOpts{format: "json"}
}

func applyAuditStringFlag(arg string, f *directory.AuditFilter) bool {
	bindings := []struct {
		prefix string
		dst    *string
	}{
		{"--source=", &f.Source},
		{"--category=", &f.Category},
		{"--action=", &f.Action},
		{"--outcome=", &f.Outcome},
		{"--actor=", &f.Actor},
		{"--target=", &f.Target},
		{"--session-id=", &f.SessionID},
		{"--correlation-id=", &f.CorrelationID},
		{"--ip=", &f.RemoteIP},
		{"--q=", &f.Query},
	}
	for idx := range bindings {
		if val, ok := strings.CutPrefix(arg, bindings[idx].prefix); ok {
			*bindings[idx].dst = strings.TrimSpace(val)
			return true
		}
	}
	return false
}

func parseAuditCLITime(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return n, nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		return ts.Unix(), nil
	}
	return 0, fmt.Errorf("invalid timestamp %q (want unix seconds or RFC3339)", raw)
}

func applyAuditIntFlag(arg string, f *directory.AuditFilter) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--token-id="); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid token-id %q", val)
		}
		f.AuthTokenID = n
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--limit="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 1 {
			return true, fmt.Errorf("invalid limit %q", val)
		}
		f.Limit = n
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--offset="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid offset %q", val)
		}
		f.Offset = n
		return true, nil
	}
	return false, nil
}

func applyAuditTimeOrOptFlag(arg string, f *directory.AuditFilter, opts *auditCLIOpts) (bool, error) {
	if val, ok := strings.CutPrefix(arg, "--from="); ok {
		ts, err := parseAuditCLITime(val)
		if err != nil {
			return true, err
		}
		f.Since = ts
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--to="); ok {
		ts, err := parseAuditCLITime(val)
		if err != nil {
			return true, err
		}
		f.Until = ts
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--format="); ok {
		opts.format = strings.ToLower(strings.TrimSpace(val))
		return true, nil
	}
	if val, ok := strings.CutPrefix(arg, "--output="); ok {
		opts.output = strings.TrimSpace(val)
		return true, nil
	}
	if arg == "--json" {
		opts.asJSON = true
		return true, nil
	}
	return false, nil
}

func parseAuditFlags(args []string) (directory.AuditFilter, auditCLIOpts, error) {
	f := directory.AuditFilter{AllScopes: true, Limit: 50}
	opts := defaultAuditCLIOpts()
	for idx := range args {
		arg := args[idx]
		if applyAuditStringFlag(arg, &f) {
			continue
		}
		handled, err := applyAuditIntFlag(arg, &f)
		if handled {
			if err != nil {
				return f, opts, err
			}
			continue
		}
		handledOpt, optErr := applyAuditTimeOrOptFlag(arg, &f, &opts)
		if handledOpt {
			if optErr != nil {
				return f, opts, optErr
			}
			continue
		}
		return f, opts, fmt.Errorf("unknown audit flag %q", arg)
	}
	return f, opts, nil
}

func runAuditList(c *cmdContext) {
	f, opts, err := parseAuditFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: audit-list: %v", err)
	}
	items, total, err := c.dir.ListAuditEvents(f)
	if err != nil {
		log.Fatalf("hermex-admin: audit-list: %v", err)
	}
	if opts.asJSON {
		raw, mErr := json.MarshalIndent(map[string]any{"events": items, "total": total}, "", "  ")
		if mErr != nil {
			log.Fatalf("hermex-admin: audit-list: %v", mErr)
		}
		outln(string(raw))
		return
	}
	outf("audit events (%d total, showing %d):\n", total, len(items))
	for idx := range items {
		ev := items[idx]
		ts := time.Unix(ev.OccurredAt, 0).UTC().Format(time.RFC3339)
		outf("  #%d %s [%s/%s] %s (%s) actor=%s target=%s corr=%s\n",
			ev.ID, ts, ev.Source, ev.Category, ev.Action, ev.Outcome, ev.Actor, ev.Target, ev.CorrelationID)
	}
}

func buildAuditExportPayload(format string, items []directory.AuditEvent, total int) ([]byte, error) {
	switch format {
	case "csv":
		return admin.RenderAuditCSV(items)
	case "ndjson":
		return admin.RenderAuditNDJSON(items), nil
	case "cef":
		return siem.RenderAuditCEF(items), nil
	case "leef":
		return siem.RenderAuditLEEF(items), nil
	case "json":
		raw, err := json.MarshalIndent(map[string]any{"events": items, "total": total}, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	default:
		return nil, fmt.Errorf("format must be json, ndjson, csv, cef, or leef (got %q)", format)
	}
}

func runAuditExport(c *cmdContext) {
	f, opts, err := parseAuditFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: audit-export: %v", err)
	}
	if f.Limit <= 0 {
		f.Limit = 1000
	}
	items, total, err := c.dir.ListAuditEvents(f)
	if err != nil {
		log.Fatalf("hermex-admin: audit-export: %v", err)
	}
	data, err := buildAuditExportPayload(opts.format, items, total)
	if err != nil {
		log.Fatalf("hermex-admin: audit-export: %v", err)
	}
	if opts.output != "" {
		if wErr := atomicfile.WriteFile(filepath.Clean(opts.output), data, 0o600); wErr != nil {
			log.Fatalf("hermex-admin: audit-export: write %s: %v", opts.output, wErr)
		}
		outf("exported %d audit events (%s) to %s\n", len(items), opts.format, opts.output)
	} else {
		outln(strings.TrimSuffix(string(data), "\n"))
	}
	recordCLIEvent(c.dir, "audit", "audit.export", opts.format, map[string]any{"format": opts.format, "count": len(items)})
}

func runAuditVerify(c *cmdContext) {
	res, err := c.dir.VerifyAuditChain()
	if err != nil {
		log.Fatalf("hermex-admin: audit-verify: %v", err)
	}
	raw, mErr := json.MarshalIndent(res, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: audit-verify: %v", mErr)
	}
	outln(string(raw))
	if !res.Valid {
		log.Fatalf("hermex-admin: audit-verify failed at event #%d: %s", res.BrokenID, res.Reason)
	}
}

func runSetAuditRetention(c *cmdContext) {
	if len(c.args) == 1 {
		st, found, err := c.dir.GetAuditSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-audit-retention: %v", err)
		}
		outf("audit trail retention: %d days (configured=%t, pruned_through_id=%d)\n", st.RetentionDays, found, st.PrunedThroughID)
		return
	}
	days, err := strconv.Atoi(c.args[1])
	if err != nil || days < 0 || days > 36500 {
		log.Fatalf("hermex-admin: set-audit-retention: invalid days %q (want 0..36500)", c.args[1])
	}
	if err := c.dir.SetAuditRetentionDays(days); err != nil {
		log.Fatalf("hermex-admin: set-audit-retention: %v", err)
	}
	outf("audit trail retention set to %d days\n", days)
}

func cliActorName() string {
	keys := []string{"SUDO_USER", "USER"}
	for idx := range keys {
		if val := strings.TrimSpace(os.Getenv(keys[idx])); val != "" {
			return val
		}
	}
	if wasInvokedAsRoot() {
		return "root"
	}
	if u, err := user.Current(); err == nil && strings.TrimSpace(u.Username) != "" {
		return u.Username
	}
	return "root"
}

var readOnlyCLICommands = map[string]bool{
	"status":                true,
	"tail-logs":             true,
	"mailq":                 true,
	"dns-records":           true,
	"check-dns":             true,
	"check-litigation-hold": true,
	"check-mailbox":         true,
	"oab-status":            true,
	"spam-history":          true,
	"taskq-status":          true,
	"audit-list":            true,
	"audit-verify":          true,
}

func isReadOnlyCLICmd(name string) bool {
	if readOnlyCLICommands[name] {
		return true
	}
	return strings.HasPrefix(name, "list-") || strings.HasPrefix(name, "show-")
}

func hasSensitiveFlagPrefix(lowerArg string) string {
	prefixes := []string{"--password=", "--passwd=", "--secret=", "--token=", "--key=", "--pass=", "--source-pass=", "--bind-password=", "--tls-key="}
	for idx := range prefixes {
		if strings.HasPrefix(lowerArg, prefixes[idx]) {
			return prefixes[idx]
		}
	}
	return ""
}

func redactCLIArgs(cmdName string, rawArgs []string) []string {
	out := make([]string, len(rawArgs))
	copy(out, rawArgs)
	if (cmdName == "create-user" || cmdName == "set-password") && len(out) > 2 {
		out[2] = "[REDACTED]"
	}
	for idx := range out {
		lower := strings.ToLower(out[idx])
		if pfx := hasSensitiveFlagPrefix(lower); pfx != "" {
			out[idx] = out[idx][:len(pfx)] + "[REDACTED]"
		}
	}
	return out
}

func cliCorrelationID() string {
	buf := make([]byte, 8)
	n, err := rand.Read(buf)
	if err != nil || n != len(buf) {
		return fmt.Sprintf("cli-%d", time.Now().UnixNano())
	}
	return "cli-" + hex.EncodeToString(buf)
}

func recordCLIEvent(dir *directory.SQLDirectory, category, action, target string, details map[string]any) {
	if dir == nil {
		return
	}
	rawDetails, mErr := json.Marshal(details)
	detailsStr := "{}"
	if mErr == nil && len(rawDetails) > 0 {
		detailsStr = string(rawDetails)
	}
	id, err := dir.RecordAuditEvent(directory.AuditEvent{
		Source:        directory.AuditSourceCLI,
		Category:      category,
		Action:        action,
		Outcome:       directory.AuditOutcomeSuccess,
		Actor:         cliActorName(),
		ActorType:     directory.AuditActorSystem,
		AuthMethod:    "local_cli",
		CorrelationID: cliCorrelationID(),
		RemoteIP:      "127.0.0.1",
		TargetType:    "cli",
		Target:        target,
		DetailsJSON:   detailsStr,
	})
	if err != nil || id < 0 {
		log.Printf("hermex-admin: cli audit record (%s): %v", action, err)
	}
}

func recordCLIAudit(dir *directory.SQLDirectory, cmdName string, rawArgs []string) {
	if dir == nil || cmdName == "" || cmdName == "audit-export" || cmdName == "serve" || cmdName == "ensure-schema" || isReadOnlyCLICmd(cmdName) {
		return
	}
	redacted := redactCLIArgs(cmdName, rawArgs)
	target := ""
	if len(redacted) > 1 && !strings.HasPrefix(redacted[1], "-") {
		target = redacted[1]
	}
	action := "cli." + strings.ReplaceAll(cmdName, "-", "_")
	recordCLIEvent(dir, "cli", action, target, map[string]any{"command": cmdName, "args": redacted[1:]})
}

func pruneAuditOnce(dir *directory.SQLDirectory, now time.Time) {
	st, found, err := dir.GetAuditSettings()
	if err != nil {
		log.Printf("hermex-admin: read audit retention: %v", err)
		return
	}
	if !found || st.RetentionDays <= 0 {
		return
	}
	cutoff := retentionCutoff(now, st.RetentionDays).Unix()
	n, pErr := dir.PruneAuditEvents(cutoff)
	if pErr != nil {
		log.Printf("hermex-admin: prune audit events: %v", pErr)
		return
	}
	if n > 0 {
		log.Printf("hermex-admin: pruned %d expired audit events", n)
	}
}

// runAuditRetention enforces the configured audit_settings retention window periodically.
func runAuditRetention(ctx context.Context, dir *directory.SQLDirectory) {
	pruneAuditOnce(dir, time.Now())
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pruneAuditOnce(dir, time.Now())
		}
	}
}
