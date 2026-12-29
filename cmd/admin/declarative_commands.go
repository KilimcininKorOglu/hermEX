package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"hermex/internal/atomicfile"
	"hermex/internal/directory"
	"hermex/internal/gitops"
)

type declExportOpts struct {
	format   string
	sections []string
	outPath  string
}

type declDiffOpts struct {
	file             string
	format           string
	prune            bool
	detailedExitCode bool
}

type declApplyOpts struct {
	file   string
	format string
	prune  bool
	dryRun bool
}

var declCommands = []command{
	{name: "config-export", args: "[--format=yaml|json] [--sections=a,b] [--out=FILE]", note: "export declarative configuration as deterministic YAML or JSON", minArgs: 1, maxArgs: 4, run: runConfigExport},
	{name: "config-validate", args: "--file=FILE [--format=yaml|json]", note: "strictly validate a declarative configuration manifest", minArgs: 2, maxArgs: 3, run: runConfigValidate},
	{name: "config-diff", args: "--file=FILE [--format=text|json] [--prune=bool] [--detailed-exitcode]", note: "show drift diff against live configuration (exit 2 on drift with --detailed-exitcode)", minArgs: 2, maxArgs: 5, run: runConfigDiff},
	{name: "config-apply", args: "--file=FILE [--prune=bool] [--dry-run=bool] [--format=text|json]", note: "idempotently apply a declarative configuration manifest", minArgs: 2, maxArgs: 5, run: runConfigApply},
	{name: "config-baseline-show", args: "", note: "show the stored declarative GitOps baseline metadata", minArgs: 0, maxArgs: 0, run: runConfigBaselineShow},
	{name: "config-baseline-set", args: "--file=FILE [--prune=bool]", note: "store a manifest as the drift detection baseline", minArgs: 2, maxArgs: 3, run: runConfigBaselineSet},
	{name: "config-runs", args: "[--limit=N]", note: "list recent declarative config plan/apply/drift runs", minArgs: 1, maxArgs: 2, run: runConfigRuns},
}

func init() {
	commands = append(commands, declCommands...)
}

func runConfigExport(c *cmdContext) {
	opts, err := parseDeclExportFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: config-export: %v", err)
	}
	m, err := gitops.Export(c.dir, opts.sections)
	if err != nil {
		log.Fatalf("hermex-admin: config-export: %v", err)
	}
	var raw []byte
	if opts.format == "json" {
		raw, err = gitops.EncodeJSON(m)
	} else {
		raw, err = gitops.EncodeYAML(m)
	}
	if err != nil {
		log.Fatalf("hermex-admin: config-export: %v", err)
	}
	if opts.outPath != "" {
		if err := atomicfile.WriteFile(opts.outPath, raw, 0o600); err != nil {
			log.Fatalf("hermex-admin: config-export: %v", err)
		}
		outf("exported %s manifest to %s (%d bytes)\n", opts.format, opts.outPath, len(raw))
		return
	}
	outf("%s", string(raw))
}

func runConfigValidate(c *cmdContext) {
	filePath, formatHint, err := parseDeclValidateFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: config-validate: %v", err)
	}
	raw, m, fmtName, err := loadAndValidateDeclManifest(filePath, formatHint, true)
	if err != nil {
		log.Fatalf("hermex-admin: config-validate: %v", err)
	}
	printCLIJSON(map[string]any{
		"valid":    true,
		"format":   fmtName,
		"sections": presentDeclSectionsCLI(m),
		"sha256":   gitops.SHA256Hex(raw),
	})
}

func runConfigDiff(c *cmdContext) {
	opts, err := parseDeclDiffFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: config-diff: %v", err)
	}
	raw, m, fmtName, err := loadAndValidateDeclManifest(opts.file, "", true)
	if err != nil {
		log.Fatalf("hermex-admin: config-diff: %v", err)
	}
	started := time.Now().UTC().Unix()
	cur, err := gitops.Export(c.dir, presentDeclSectionsCLI(m))
	if err != nil {
		log.Fatalf("hermex-admin: config-diff: %v", err)
	}
	plan := gitops.Diff(cur, m, opts.prune)
	recordCLIDeclPlanRun(c, plan, fmtName, raw, opts.prune, started)
	if opts.format == "json" {
		printCLIJSON(plan)
	} else {
		outf("%s", gitops.FormatPlanText(plan))
	}
	if code := declDiffExitCode(plan.HasDrift(), opts.detailedExitCode); code != 0 {
		if err := outputErr(); err != nil {
			log.Printf("hermex-admin: config-diff: %v", err)
		}
		os.Exit(code)
	}
}

func runConfigApply(c *cmdContext) {
	opts, err := parseDeclApplyFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: config-apply: %v", err)
	}
	raw, m, fmtName, err := loadAndValidateDeclManifest(opts.file, "", true)
	if err != nil {
		log.Fatalf("hermex-admin: config-apply: %v", err)
	}
	started := time.Now().UTC().Unix()
	rep, applyErr := gitops.Apply(c.dir, m, gitops.ApplyOptions{
		Prune:           opts.prune,
		DryRun:          opts.dryRun,
		AllowEnvSecrets: true,
		DomainHomedir:   c.cfg.HomedirFor,
	})
	runID := recordCLIDeclApplyRun(c, rep.Plan, fmtName, raw, opts.prune, opts.dryRun, started, applyErr)
	if applyErr != nil {
		log.Fatalf("hermex-admin: config-apply: %v", applyErr)
	}
	if !opts.dryRun {
		emitCLIDeclAppliedWebhook(c, runID, rep, gitops.SHA256Hex(raw))
	}
	if opts.format == "json" {
		printCLIJSON(rep)
		return
	}
	outf("%s", gitops.FormatPlanText(rep.Plan))
}

func runConfigBaselineShow(c *cmdContext) {
	b, found, err := c.dir.GetDeclarativeBaseline()
	if err != nil {
		log.Fatalf("hermex-admin: config-baseline-show: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: config-baseline-show: no baseline configured")
	}
	printCLIJSON(map[string]any{
		"format":           b.Format,
		"sha256":           b.SHA256,
		"prune_default":    b.PruneDefault,
		"last_drift_count": b.LastDriftCount,
		"last_checked_at":  b.LastCheckedAt,
		"updated_by":       b.UpdatedBy,
		"updated_at":       b.UpdatedAt,
		"content_bytes":    len(b.ContentText),
	})
}

func runConfigBaselineSet(c *cmdContext) {
	filePath, prune, err := parseDeclBaselineSetFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: config-baseline-set: %v", err)
	}
	raw, _, fmtName, err := loadAndValidateDeclManifest(filePath, "", false)
	if err != nil {
		log.Fatalf("hermex-admin: config-baseline-set: %v", err)
	}
	in := directory.DeclarativeConfigBaseline{
		Format:       fmtName,
		ContentText:  string(raw),
		SHA256:       gitops.SHA256Hex(raw),
		PruneDefault: prune,
		UpdatedBy:    "cli",
	}
	if err := c.dir.SetDeclarativeBaseline(in); err != nil {
		log.Fatalf("hermex-admin: config-baseline-set: %v", err)
	}
	printCLIJSON(map[string]any{
		"saved":         true,
		"format":        in.Format,
		"sha256":        in.SHA256,
		"prune_default": in.PruneDefault,
	})
}

func runConfigRuns(c *cmdContext) {
	limit := 30
	if len(c.args) > 1 {
		raw, ok := strings.CutPrefix(c.args[1], "--limit=")
		if !ok {
			log.Fatalf("hermex-admin: config-runs: unknown option %q", c.args[1])
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || v <= 0 || v > 200 {
			log.Fatalf("hermex-admin: config-runs: invalid limit %q", raw)
		}
		limit = v
	}
	runs, err := c.dir.ListDeclarativeConfigRuns(limit)
	if err != nil {
		log.Fatalf("hermex-admin: config-runs: %v", err)
	}
	printCLIJSON(runs)
}

func parseDeclExportFlags(args []string) (declExportOpts, error) {
	opts := declExportOpts{format: "yaml"}
	for i := range args {
		if err := applyDeclExportArg(&opts, args[i]); err != nil {
			return declExportOpts{}, err
		}
	}
	return opts, nil
}

func applyDeclExportArg(opts *declExportOpts, arg string) error {
	if val, ok := strings.CutPrefix(arg, "--format="); ok {
		f := strings.ToLower(strings.TrimSpace(val))
		if f != "yaml" && f != "json" {
			return fmt.Errorf("unsupported format %q (expected yaml or json)", val)
		}
		opts.format = f
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--sections="); ok {
		secs, err := parseCLIDeclSections(val)
		if err != nil {
			return err
		}
		opts.sections = secs
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--out="); ok {
		opts.outPath = strings.TrimSpace(val)
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseCLIDeclSections(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		clean := strings.ToLower(strings.TrimSpace(parts[i]))
		if clean == "" {
			continue
		}
		if !slices.Contains(gitops.AllSections, clean) {
			return nil, fmt.Errorf("unknown section %q", clean)
		}
		out = append(out, clean)
	}
	return out, nil
}

func parseDeclValidateFlags(args []string) (filePath, formatHint string, err error) {
	for i := range args {
		if val, ok := strings.CutPrefix(args[i], "--file="); ok {
			filePath = strings.TrimSpace(val)
			continue
		}
		if val, ok := strings.CutPrefix(args[i], "--format="); ok {
			formatHint = strings.TrimSpace(val)
			continue
		}
		return "", "", fmt.Errorf("unknown option %q", args[i])
	}
	if filePath == "" {
		return "", "", errors.New("--file=FILE is required")
	}
	return filePath, formatHint, nil
}

func parseDeclDiffFlags(args []string) (declDiffOpts, error) {
	opts := declDiffOpts{format: "text"}
	for i := range args {
		if err := applyDeclDiffArg(&opts, args[i]); err != nil {
			return declDiffOpts{}, err
		}
	}
	if opts.file == "" {
		return declDiffOpts{}, errors.New("--file=FILE is required")
	}
	return opts, nil
}

func applyDeclDiffArg(opts *declDiffOpts, arg string) error {
	if arg == "--detailed-exitcode" {
		opts.detailedExitCode = true
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--file="); ok {
		opts.file = strings.TrimSpace(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--format="); ok {
		f := strings.ToLower(strings.TrimSpace(val))
		if f != "text" && f != "json" {
			return fmt.Errorf("unsupported format %q (expected text or json)", val)
		}
		opts.format = f
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--prune="); ok {
		return applyCLIBoolFlag(val, &opts.prune)
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseDeclApplyFlags(args []string) (declApplyOpts, error) {
	opts := declApplyOpts{format: "text"}
	for i := range args {
		if err := applyDeclApplyArg(&opts, args[i]); err != nil {
			return declApplyOpts{}, err
		}
	}
	if opts.file == "" {
		return declApplyOpts{}, errors.New("--file=FILE is required")
	}
	return opts, nil
}

func applyDeclApplyArg(opts *declApplyOpts, arg string) error {
	if val, ok := strings.CutPrefix(arg, "--file="); ok {
		opts.file = strings.TrimSpace(val)
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--format="); ok {
		f := strings.ToLower(strings.TrimSpace(val))
		if f != "text" && f != "json" {
			return fmt.Errorf("unsupported format %q (expected text or json)", val)
		}
		opts.format = f
		return nil
	}
	if val, ok := strings.CutPrefix(arg, "--prune="); ok {
		return applyCLIBoolFlag(val, &opts.prune)
	}
	if val, ok := strings.CutPrefix(arg, "--dry-run="); ok {
		return applyCLIBoolFlag(val, &opts.dryRun)
	}
	return fmt.Errorf("unknown option %q", arg)
}

func parseDeclBaselineSetFlags(args []string) (filePath string, prune bool, err error) {
	for i := range args {
		if val, ok := strings.CutPrefix(args[i], "--file="); ok {
			filePath = strings.TrimSpace(val)
			continue
		}
		if val, ok := strings.CutPrefix(args[i], "--prune="); ok {
			if bErr := applyCLIBoolFlag(val, &prune); bErr != nil {
				return "", false, bErr
			}
			continue
		}
		return "", false, fmt.Errorf("unknown option %q", args[i])
	}
	if filePath == "" {
		return "", false, errors.New("--file=FILE is required")
	}
	return filePath, prune, nil
}

func applyCLIBoolFlag(val string, dst *bool) error {
	b, err := parseOnOffFlag(val)
	if err != nil {
		return err
	}
	*dst = *b
	return nil
}

func declDiffExitCode(hasDrift, detailed bool) int {
	if detailed && hasDrift {
		return 2
	}
	return 0
}

func loadAndValidateDeclManifest(filePath, formatHint string, allowEnvSecrets bool) ([]byte, gitops.Manifest, string, error) {
	// #nosec G304 -- operator CLI manifest file argument
	f, err := os.Open(filePath)
	if err != nil {
		return nil, gitops.Manifest{}, "", err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, gitops.MaxManifestBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, gitops.Manifest{}, "", errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return nil, gitops.Manifest{}, "", closeErr
	}
	if len(raw) > gitops.MaxManifestBytes {
		return nil, gitops.Manifest{}, "", fmt.Errorf("manifest exceeds %d bytes", gitops.MaxManifestBytes)
	}
	m, fmtName, err := gitops.Decode(raw, formatHint)
	if err != nil {
		return nil, gitops.Manifest{}, "", err
	}
	if err := gitops.Validate(m, allowEnvSecrets); err != nil {
		return nil, gitops.Manifest{}, "", err
	}
	return raw, m, fmtName, nil
}

func recordCLIDeclPlanRun(c *cmdContext, plan gitops.Plan, fmtName string, raw []byte, prune bool, started int64) {
	status := directory.DeclStatusInSync
	if plan.HasDrift() {
		status = directory.DeclStatusDrift
	}
	diffJSON := marshalCLIDiffJSON(plan)
	if _, err := c.dir.InsertDeclarativeConfigRun(directory.DeclarativeConfigRun{
		Action:         directory.DeclActionPlan,
		TriggerType:    "cli",
		Actor:          "cli",
		Format:         fmtName,
		ManifestSHA256: gitops.SHA256Hex(raw),
		Prune:          prune,
		DryRun:         true,
		Creates:        plan.Creates,
		Updates:        plan.Updates,
		Deletes:        plan.Deletes,
		Unmanaged:      plan.Unmanaged,
		Status:         status,
		Summary:        formatCLISummary(plan),
		DiffJSON:       diffJSON,
		StartedAt:      started,
		FinishedAt:     time.Now().UTC().Unix(),
	}); err != nil {
		log.Printf("hermex-admin: config-diff: could not record run: %v", err)
	}
}

func recordCLIDeclApplyRun(c *cmdContext, plan gitops.Plan, fmtName string, raw []byte, prune, dryRun bool, started int64, applyErr error) int64 {
	run := directory.DeclarativeConfigRun{
		Action:         directory.DeclActionApply,
		TriggerType:    "cli",
		Actor:          "cli",
		Format:         fmtName,
		ManifestSHA256: gitops.SHA256Hex(raw),
		Prune:          prune,
		DryRun:         dryRun,
		Creates:        plan.Creates,
		Updates:        plan.Updates,
		Deletes:        plan.Deletes,
		Unmanaged:      plan.Unmanaged,
		Status:         directory.DeclStatusApplied,
		Summary:        formatCLISummary(plan),
		DiffJSON:       marshalCLIDiffJSON(plan),
		StartedAt:      started,
		FinishedAt:     time.Now().UTC().Unix(),
	}
	if applyErr != nil {
		run.Errors = 1
		run.Status = directory.DeclStatusError
		run.Summary = applyErr.Error()
	} else if dryRun {
		run.Status = directory.DeclStatusInSync
		if plan.HasDrift() {
			run.Status = directory.DeclStatusDrift
		}
	}
	id, err := c.dir.InsertDeclarativeConfigRun(run)
	if err != nil {
		log.Printf("hermex-admin: config-apply: could not record run: %v", err)
		return 0
	}
	return id
}

func emitCLIDeclAppliedWebhook(c *cmdContext, runID int64, rep gitops.ApplyReport, sha string) {
	if _, err := c.dir.EnqueueWebhookEvent(directory.WebhookEvent{
		EventType: directory.WebhookEventConfigApplied,
		DomainID:  0,
		Actor:     "cli",
		Data: map[string]any{
			"run_id":    runID,
			"trigger":   "cli",
			"creates":   rep.Plan.Creates,
			"updates":   rep.Plan.Updates,
			"deletes":   rep.Plan.Deletes,
			"unmanaged": rep.Plan.Unmanaged,
			"sha256":    sha,
			"summary":   formatCLISummary(rep.Plan),
		},
	}); err != nil {
		log.Printf("hermex-admin: config-apply: could not enqueue webhook: %v", err)
	}
}

func formatCLISummary(p gitops.Plan) string {
	return fmt.Sprintf("%d create, %d update, %d delete, %d unmanaged", p.Creates, p.Updates, p.Deletes, p.Unmanaged)
}

func marshalCLIDiffJSON(p gitops.Plan) string {
	raw, err := json.Marshal(p.Changes)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func presentDeclSectionsCLI(m gitops.Manifest) []string {
	var out []string
	if m.Antispam != nil {
		out = append(out, "antispam")
	}
	if m.Domains != nil {
		out = append(out, "domains")
	}
	if m.TransportRules != nil {
		out = append(out, "transport_rules")
	}
	if m.DLPRules != nil {
		out = append(out, "dlp_rules")
	}
	if m.MRM != nil {
		out = append(out, "mrm")
	}
	if m.RBACRoles != nil {
		out = append(out, "rbac_roles")
	}
	if m.Webhooks != nil {
		out = append(out, "webhooks")
	}
	if m.EgressPools != nil {
		out = append(out, "egress_pools")
	}
	return out
}
