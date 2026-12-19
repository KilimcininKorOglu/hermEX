package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/execbrief"
)

var execBriefCommands = []command{
	{
		name:    "list-executive-briefs",
		args:    "[--json]",
		note:    "list scheduled executive security brief policies",
		minArgs: 1, maxArgs: 2,
		run: runListExecBriefs,
	},
	{
		name:    "create-executive-brief",
		args:    "--name=<name> [--scope=global|org|domain] [--scope-id=<id>] [--day=0..6] [--hour=0..23] [--minute=0..59] [--lang=en|tr] [--days=7] [--extra=<a,b>] [--no-admins] [--no-pdf] [--no-dns] [--disabled] [--json]",
		note:    "create a scheduled executive security brief policy",
		minArgs: 2, maxArgs: 15,
		run: runCreateExecBrief,
	},
	{
		name:    "update-executive-brief",
		args:    "<id> [--name=<name>] [--scope=global|org|domain] [--scope-id=<id>] [--day=0..6] [--hour=0..23] [--minute=0..59] [--lang=en|tr] [--days=7] [--extra=<a,b>] [--auto-admins=on|off] [--pdf=on|off] [--dns=on|off] [--enabled=on|off] [--json]",
		note:    "update an existing executive security brief policy",
		minArgs: 2, maxArgs: 16,
		run: runUpdateExecBrief,
	},
	{
		name:    "delete-executive-brief",
		args:    "<id>",
		note:    "delete an executive security brief policy by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeleteExecBrief,
	},
	{
		name:    "preview-executive-brief",
		args:    "[--scope=global|org|domain] [--scope-id=<id>] [--days=7] [--lang=en|tr] [--live-dns] [--html=<file>] [--pdf=<file>] [--json]",
		note:    "build an executive security brief preview without sending email",
		minArgs: 1, maxArgs: 9,
		run: runPreviewExecBrief,
	},
	{
		name:    "send-executive-brief",
		args:    "<policy-id> [--json]",
		note:    "generate, store, and email an executive security brief for a policy ID",
		minArgs: 2, maxArgs: 3,
		run: runSendExecBrief,
	},
	{
		name:    "list-executive-brief-runs",
		args:    "[--policy-id=<id>] [--limit=N] [--json]",
		note:    "list recent executive security brief execution runs",
		minArgs: 1, maxArgs: 4,
		run: runListExecBriefRuns,
	},
}

func init() {
	commands = append(commands, execBriefCommands...)
}

type execBriefCLIFlags struct {
	policy  directory.ExecutiveBriefPolicy
	jsonOut bool
	htmlOut string
	pdfOut  string
	liveDNS bool
}

func parseExecBriefCreateFlags(args []string) (directory.ExecutiveBriefPolicy, bool, error) {
	p := directory.ExecutiveBriefPolicy{
		ScopeType: directory.ExecutiveBriefScopeGlobal, Enabled: true,
		DayOfWeek: 1, HourUTC: 8, MinuteUTC: 0, Lang: "en",
		AutoIncludeAdmins: true, IncludePDF: true, LiveDNSChecks: true, LookbackDays: 7,
	}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyExecBriefFlag(args[i], &p); err != nil {
			return p, false, err
		}
	}
	p = directory.NormalizeExecutiveBriefPolicy(p)
	return p, jsonOut, directory.ValidateExecutiveBriefPolicy(p)
}

func applyExecBriefFlag(arg string, p *directory.ExecutiveBriefPolicy) error {
	if handled, err := applyExecBriefBoolFlag(arg, p); handled {
		return err
	}
	if handled, err := applyExecBriefStringFlag(arg, p); handled {
		return err
	}
	if handled, err := applyExecBriefIntFlag(arg, p); handled {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyExecBriefBoolFlag(arg string, p *directory.ExecutiveBriefPolicy) (bool, error) {
	switch arg {
	case "--no-admins":
		p.AutoIncludeAdmins = false
	case "--no-pdf":
		p.IncludePDF = false
	case "--no-dns":
		p.LiveDNSChecks = false
	case "--live-dns":
		p.LiveDNSChecks = true
	case "--disabled":
		p.Enabled = false
	default:
		return applyExecBriefToggleFlag(arg, p)
	}
	return true, nil
}

func applyExecBriefToggleFlag(arg string, p *directory.ExecutiveBriefPolicy) (bool, error) {
	pairs := []struct {
		prefix string
		dst    *bool
	}{
		{"--auto-admins=", &p.AutoIncludeAdmins},
		{"--pdf=", &p.IncludePDF},
		{"--dns=", &p.LiveDNSChecks},
		{"--enabled=", &p.Enabled},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			b, err := parseOnOffBool(v)
			if err != nil {
				return true, err
			}
			*pairs[i].dst = b
			return true, nil
		}
	}
	return false, nil
}

func applyExecBriefStringFlag(arg string, p *directory.ExecutiveBriefPolicy) (bool, error) {
	if v, ok := strings.CutPrefix(arg, "--name="); ok {
		p.Name = v
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--scope="); ok {
		p.ScopeType = v
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--lang="); ok {
		p.Lang = v
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--extra="); ok {
		p.ExtraRecipients = splitCommaAddrs(v)
		return true, nil
	}
	return false, nil
}

func applyExecBriefIntFlag(arg string, p *directory.ExecutiveBriefPolicy) (bool, error) {
	if v, ok := strings.CutPrefix(arg, "--scope-id="); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid --scope-id %q", v)
		}
		p.ScopeID = n
		return true, nil
	}
	pairs := []struct {
		prefix string
		dst    *int
	}{
		{"--day=", &p.DayOfWeek},
		{"--hour=", &p.HourUTC},
		{"--minute=", &p.MinuteUTC},
		{"--days=", &p.LookbackDays},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return true, fmt.Errorf("invalid integer for %s: %q", pairs[i].prefix, v)
			}
			*pairs[i].dst = n
			return true, nil
		}
	}
	return false, nil
}

func parseOnOffBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "1", "yes":
		return true, nil
	case "off", "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("expected on/off, got %q", raw)
	}
}

func parseExecBriefPreviewFlags(args []string) (execBriefCLIFlags, error) {
	f := execBriefCLIFlags{
		policy: directory.ExecutiveBriefPolicy{
			ScopeType: directory.ExecutiveBriefScopeGlobal, LookbackDays: 7, Lang: "en",
		},
	}
	for i := range args {
		if err := applyPreviewFlag(args[i], &f); err != nil {
			return f, err
		}
	}
	if !directory.ValidExecutiveBriefScope(f.policy.ScopeType, f.policy.ScopeID) {
		return f, fmt.Errorf("invalid scope %s:%d", f.policy.ScopeType, f.policy.ScopeID)
	}
	if f.policy.Lang != "en" && f.policy.Lang != "tr" {
		return f, fmt.Errorf("invalid lang %q", f.policy.Lang)
	}
	return f, nil
}

func applyPreviewFlag(arg string, f *execBriefCLIFlags) error {
	switch {
	case arg == "--json":
		f.jsonOut = true
	case arg == "--live-dns":
		f.liveDNS = true
	case strings.HasPrefix(arg, "--html="):
		f.htmlOut = strings.TrimPrefix(arg, "--html=")
	case strings.HasPrefix(arg, "--pdf="):
		f.pdfOut = strings.TrimPrefix(arg, "--pdf=")
	default:
		return applyExecBriefFlag(arg, &f.policy)
	}
	return nil
}

func runListExecBriefs(c *cmdContext) {
	jsonOut := len(c.args) == 2 && c.args[1] == "--json"
	if len(c.args) == 2 && !jsonOut {
		log.Fatalf("hermex-admin: list-executive-briefs: unknown option %q", c.args[1])
	}
	list, err := c.dir.ListExecutiveBriefPolicies()
	if err != nil {
		log.Fatalf("hermex-admin: list-executive-briefs: %v", err)
	}
	if jsonOut {
		printExecBriefJSON(list)
		return
	}
	outf("%-4s %-24s %-12s %-10s %-5s %-8s %s\n", "ID", "NAME", "SCOPE", "UTC", "LANG", "ENABLED", "LAST_STATUS")
	for i := range list {
		p := list[i]
		outf("%-4d %-24s %-12s D%d %02d:%02d   %-5s %-8t %s\n",
			p.ID, p.Name, fmt.Sprintf("%s:%d", p.ScopeType, p.ScopeID), p.DayOfWeek, p.HourUTC, p.MinuteUTC, p.Lang, p.Enabled, p.LastStatus)
	}
}

func runCreateExecBrief(c *cmdContext) {
	pol, jsonOut, err := parseExecBriefCreateFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-executive-brief: %v", err)
	}
	pol.CreatedBy = "cli"
	saved, cErr := c.dir.CreateExecutiveBriefPolicy(pol)
	if cErr != nil {
		log.Fatalf("hermex-admin: create-executive-brief: %v", cErr)
	}
	if jsonOut {
		printExecBriefJSON(saved)
		return
	}
	outf("created executive brief policy #%d (%s)\n", saved.ID, saved.Name)
}

func runUpdateExecBrief(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: update-executive-brief: invalid id %q", c.args[1])
	}
	cur, found, gErr := c.dir.GetExecutiveBriefPolicy(id)
	if gErr != nil || !found {
		log.Fatalf("hermex-admin: update-executive-brief: policy %d not found", id)
	}
	jsonOut, fErr := applyUpdateExecBriefArgs(c.args[2:], &cur)
	if fErr != nil {
		log.Fatalf("hermex-admin: update-executive-brief: %v", fErr)
	}
	updated, exists, uErr := c.dir.UpdateExecutiveBriefPolicy(cur)
	if uErr != nil || !exists {
		log.Fatalf("hermex-admin: update-executive-brief: %v", uErr)
	}
	printExecBriefResult(jsonOut, updated, "updated executive brief policy #%d (%s)\n", updated.ID, updated.Name)
}

func applyUpdateExecBriefArgs(args []string, cur *directory.ExecutiveBriefPolicy) (bool, error) {
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyExecBriefFlag(args[i], cur); err != nil {
			return false, err
		}
	}
	return jsonOut, nil
}

func printExecBriefResult(jsonOut bool, v any, format string, args ...any) {
	if jsonOut {
		printExecBriefJSON(v)
		return
	}
	outf(format, args...)
}

func runDeleteExecBrief(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: delete-executive-brief: invalid id %q", c.args[1])
	}
	ok, dErr := c.dir.DeleteExecutiveBriefPolicy(id)
	if dErr != nil {
		log.Fatalf("hermex-admin: delete-executive-brief: %v", dErr)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-executive-brief: policy %d not found", id)
	}
	outf("deleted executive brief policy #%d\n", id)
}

func runPreviewExecBrief(c *cmdContext) {
	f, err := parseExecBriefPreviewFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: preview-executive-brief: %v", err)
	}
	srv := admin.NewServer(c.dir, c.cfg, []byte("cli-local-preview-key"))
	rep, bErr := execbrief.Build(context.Background(), execbrief.Deps{
		Dir: c.dir, Resolver: net.DefaultResolver, Quota: srv.ReadMailboxQuotaBytes, Now: time.Now,
	}, execbrief.BuildOptions{
		ScopeType: f.policy.ScopeType, ScopeID: f.policy.ScopeID,
		LookbackDays: f.policy.LookbackDays, LiveDNSChecks: f.liveDNS, SaveSnapshot: false,
	})
	if bErr != nil {
		log.Fatalf("hermex-admin: preview-executive-brief: %v", bErr)
	}
	writePreviewArtifacts(f, rep)
	if f.jsonOut {
		printExecBriefJSON(rep)
		return
	}
	outln(execbrief.RenderText(rep, f.policy.Lang))
}

func writePreviewArtifacts(f execBriefCLIFlags, rep execbrief.Report) {
	if f.htmlOut != "" {
		htmlBody, err := execbrief.RenderHTML(rep, f.policy.Lang)
		if err != nil {
			log.Fatalf("hermex-admin: render html: %v", err)
		}
		if wErr := atomicfile.WriteFile(f.htmlOut, []byte(htmlBody), 0600); wErr != nil {
			log.Fatalf("hermex-admin: write html: %v", wErr)
		}
	}
	if f.pdfOut != "" {
		pdfBytes, err := execbrief.RenderPDF(rep, f.policy.Lang)
		if err != nil {
			log.Fatalf("hermex-admin: render pdf: %v", err)
		}
		if wErr := atomicfile.WriteFile(f.pdfOut, pdfBytes, 0600); wErr != nil {
			log.Fatalf("hermex-admin: write pdf: %v", wErr)
		}
	}
}

func runSendExecBrief(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: send-executive-brief: invalid id %q", c.args[1])
	}
	jsonOut := parseOptionalJSONFlag("send-executive-brief", c.args[2:])
	pol, found, gErr := c.dir.GetExecutiveBriefPolicy(id)
	if gErr != nil || !found {
		log.Fatalf("hermex-admin: send-executive-brief: policy %d not found", id)
	}
	srv := admin.NewServer(c.dir, c.cfg, []byte("cli-local-send-key"))
	srv.SetExecutiveBriefSender(newExecutiveBriefMailSender(c.dir, c.cfg))
	run, rep, rErr := srv.ExecuteExecutiveBrief(context.Background(), c.dir, pol, "cli", "cli", true)
	if rErr != nil {
		log.Fatalf("hermex-admin: send-executive-brief: %v", rErr)
	}
	markSentExecBriefPolicy(c.dir, pol, run)
	printExecBriefResult(jsonOut, map[string]any{"run": run, "report": rep},
		"run #%d status=%s delivered=%d failed=%d score=%d blocked=%d\n",
		run.ID, run.Status, run.DeliveredCount, run.FailedCount, run.ComplianceScore, run.BlockedThreats)
}

func parseOptionalJSONFlag(cmdName string, extra []string) bool {
	if len(extra) == 0 {
		return false
	}
	if extra[0] == "--json" {
		return true
	}
	log.Fatalf("hermex-admin: %s: unknown option %q", cmdName, extra[0])
	return false
}

func markSentExecBriefPolicy(dir *directory.SQLDirectory, pol directory.ExecutiveBriefPolicy, run directory.ExecutiveBriefRun) {
	next := pol.NextRunAt
	if pol.Enabled {
		next = directory.ComputeNextExecutiveBriefRun(pol.DayOfWeek, pol.HourUTC, pol.MinuteUTC, time.Now().UTC())
	}
	if mErr := dir.MarkExecutiveBriefPolicyRun(pol.ID, run.Status, run.ErrorText, run.CreatedAt, next); mErr != nil {
		log.Fatalf("hermex-admin: send-executive-brief: mark run: %v", mErr)
	}
}

func runListExecBriefRuns(c *cmdContext) {
	polID, limit, jsonOut, pErr := parseListExecBriefRunsFlags(c.args[1:])
	if pErr != nil {
		log.Fatalf("hermex-admin: list-executive-brief-runs: %v", pErr)
	}
	runs, err := c.dir.ListExecutiveBriefRuns(polID, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-executive-brief-runs: %v", err)
	}
	if jsonOut {
		printExecBriefJSON(runs)
		return
	}
	outf("%-4s %-22s %-10s %-10s %-7s %-6s %-6s\n", "ID", "POLICY", "SCOPE", "STATUS", "DELIV", "SCORE", "THREAT")
	for i := range runs {
		r := runs[i]
		outf("%-4d %-22s %-10s %-10s %d/%-5d %-6d %-6d\n",
			r.ID, r.PolicyName, fmt.Sprintf("%s:%d", r.ScopeType, r.ScopeID), r.Status, r.DeliveredCount, r.FailedCount, r.ComplianceScore, r.BlockedThreats)
	}
}

func parseListExecBriefRunsFlags(args []string) (int64, int, bool, error) {
	var polID int64
	limit := 30
	jsonOut := false
	for i := range args {
		if err := applyListRunsFlag(args[i], &polID, &limit, &jsonOut); err != nil {
			return 0, 0, false, err
		}
	}
	return polID, limit, jsonOut, nil
}

func applyListRunsFlag(arg string, polID *int64, limit *int, jsonOut *bool) error {
	if arg == "--json" {
		*jsonOut = true
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--policy-id="); ok {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil || parsed < 0 {
			return fmt.Errorf("invalid --policy-id")
		}
		*polID = parsed
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--limit="); ok {
		parsed, err := strconv.Atoi(v)
		if err != nil || parsed < 1 || parsed > 200 {
			return fmt.Errorf("invalid --limit")
		}
		*limit = parsed
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func printExecBriefJSON(v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: marshal json: %v", err)
	}
	outln(string(raw))
}
