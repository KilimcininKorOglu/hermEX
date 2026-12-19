package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/dmarctools"
)

var dmarcSPFCommands = []command{
	{name: "show-domain-dmarc-policy", args: "<domain> [--json]", note: "show a domain's DMARC/ruf policy and generated _dmarc TXT record", minArgs: 2, maxArgs: 3, run: runShowDomainDMARCPolicy},
	{name: "set-domain-dmarc-policy", args: "<domain> [options]...", note: "update a domain's DMARC/ruf policy (--p=, --sp=, --pct=, --adkim=, --aspf=, --rua=, --ruf-enabled=, --ruf=, --fo=, --redact-pii=)", minArgs: 2, maxArgs: 0, run: runSetDomainDMARCPolicy},
	{name: "simulate-dmarc-policy", args: "<domain> [options]...", note: "simulate DMARC policy transitions against real rua records (--adkim=, --aspf=, --pct=, --sp=, --days=, --json)", minArgs: 2, maxArgs: 0, run: runSimulateDMARCPolicyCLI},
	{name: "validate-spf", args: "<domain> [options]...", note: "validate an SPF record against RFC 7208 lookup limits (--record=, --json)", minArgs: 2, maxArgs: 0, run: runValidateSPFCLI},
	{name: "show-spf-flattener", args: "<domain> [--json]", note: "show a domain's SPF flattener configuration, chunks, and drift status", minArgs: 2, maxArgs: 3, run: runShowSPFFlattener},
	{name: "set-spf-flattener", args: "<domain> [options]...", note: "configure and flatten a domain's SPF record (--enabled=, --source=, --interval=)", minArgs: 2, maxArgs: 0, run: runSetSPFFlattener},
	{name: "refresh-spf-flattener", args: "<domain> [--json]", note: "re-resolve upstream SPF includes and detect IP drift", minArgs: 2, maxArgs: 3, run: runRefreshSPFFlattener},
}

func init() {
	commands = append(commands, dmarcSPFCommands...)
}

func resolveCLIDomainDetail(dir *directory.SQLDirectory, nameOrID string) (directory.DomainDetail, error) {
	id, err := resolveDomainID(dir, nameOrID)
	if err != nil {
		return directory.DomainDetail{}, err
	}
	dd, found, err := dir.GetDomain(id)
	if err != nil {
		return directory.DomainDetail{}, err
	}
	if !found {
		return directory.DomainDetail{}, fmt.Errorf("domain %q not found", nameOrID)
	}
	return dd, nil
}

func parseOptionalJSONArg(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if len(args) == 1 && args[0] == "--json" {
		return true, nil
	}
	return false, fmt.Errorf("unknown option %q", args[0])
}

func runShowDomainDMARCPolicy(c *cmdContext) {
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dmarc-policy: %v", err)
	}
	asJSON, err := parseOptionalJSONArg(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dmarc-policy: %v", err)
	}
	pol, custom, err := c.dir.GetDomainDMARCPolicy(dd.ID, dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-dmarc-policy: %v", err)
	}
	rec := dmarctools.BuildDMARCRecord(pol)
	if asJSON {
		printJSONOut(map[string]any{"policy": pol, "custom": custom, "record": rec})
		return
	}
	outf("domain=%s custom=%t record=%q ruf_enabled=%t redact_pii=%t\n", dd.Name, custom, rec, pol.RUFEnabled, pol.RedactRUFPII)
}

func applyDMARCPolicyFlag(pol *directory.DomainDMARCPolicy, arg string) error {
	if handled, err := applyDMARCPolicyCoreFlag(pol, arg); handled || err != nil {
		return err
	}
	return applyDMARCPolicyReportingFlag(pol, arg)
}

func applyDMARCPolicyCoreFlag(pol *directory.DomainDMARCPolicy, arg string) (bool, error) {
	switch {
	case strings.HasPrefix(arg, "--p="):
		pol.P = strings.TrimPrefix(arg, "--p=")
		return true, nil
	case strings.HasPrefix(arg, "--sp="):
		pol.SP = strings.TrimPrefix(arg, "--sp=")
		return true, nil
	case strings.HasPrefix(arg, "--pct="):
		return true, parseIntFlag(strings.TrimPrefix(arg, "--pct="), &pol.Pct)
	case strings.HasPrefix(arg, "--adkim="):
		pol.ADKIM = strings.TrimPrefix(arg, "--adkim=")
		return true, nil
	case strings.HasPrefix(arg, "--aspf="):
		pol.ASPF = strings.TrimPrefix(arg, "--aspf=")
		return true, nil
	}
	return false, nil
}

func applyDMARCPolicyReportingFlag(pol *directory.DomainDMARCPolicy, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--rua="):
		pol.RUAURI = strings.TrimPrefix(arg, "--rua=")
	case strings.HasPrefix(arg, "--ruf-enabled="):
		pol.RUFEnabled = parseBoolFlag(strings.TrimPrefix(arg, "--ruf-enabled="))
	case strings.HasPrefix(arg, "--ruf="):
		pol.RUFURI = strings.TrimPrefix(arg, "--ruf=")
	case strings.HasPrefix(arg, "--fo="):
		pol.FO = strings.TrimPrefix(arg, "--fo=")
	case strings.HasPrefix(arg, "--redact-pii="):
		pol.RedactRUFPII = parseBoolFlag(strings.TrimPrefix(arg, "--redact-pii="))
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetDomainDMARCPolicy(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: set-domain-dmarc-policy: specify at least one option")
	}
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dmarc-policy: %v", err)
	}
	pol, _, err := c.dir.GetDomainDMARCPolicy(dd.ID, dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dmarc-policy: %v", err)
	}
	for _, arg := range c.args[2:] {
		if fErr := applyDMARCPolicyFlag(&pol, arg); fErr != nil {
			log.Fatalf("hermex-admin: set-domain-dmarc-policy: %v", fErr)
		}
	}
	saved, err := c.dir.SetDomainDMARCPolicy(pol, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: set-domain-dmarc-policy: %v", err)
	}
	outf("updated DMARC policy for %s: %s\n", dd.Name, dmarctools.BuildDMARCRecord(saved))
}

func parseSimulateDMARCArgs(args []string, domain string) (dmarctools.SimOptions, int, bool, error) {
	opts := dmarctools.SimOptions{Domain: domain, Pct: 100}
	days := 0
	asJSON := false
	for _, arg := range args {
		if err := applySimulateDMARCFlag(&opts, &days, &asJSON, arg); err != nil {
			return opts, days, asJSON, err
		}
	}
	if opts.Pct < 0 || opts.Pct > 100 || days < 0 || days > 3650 {
		return opts, days, asJSON, fmt.Errorf("pct must be 0..100 and days must be 0..3650")
	}
	return opts, days, asJSON, nil
}

func applySimulateDMARCFlag(opts *dmarctools.SimOptions, days *int, asJSON *bool, arg string) error {
	switch {
	case arg == "--json":
		*asJSON = true
	case strings.HasPrefix(arg, "--adkim="):
		opts.ADKIM = strings.TrimPrefix(arg, "--adkim=")
	case strings.HasPrefix(arg, "--aspf="):
		opts.ASPF = strings.TrimPrefix(arg, "--aspf=")
	case strings.HasPrefix(arg, "--sp="):
		opts.SP = strings.TrimPrefix(arg, "--sp=")
	case strings.HasPrefix(arg, "--pct="):
		return parseIntFlag(strings.TrimPrefix(arg, "--pct="), &opts.Pct)
	case strings.HasPrefix(arg, "--days="):
		return parseIntFlag(strings.TrimPrefix(arg, "--days="), days)
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSimulateDMARCPolicyCLI(c *cmdContext) {
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: simulate-dmarc-policy: %v", err)
	}
	opts, days, asJSON, err := parseSimulateDMARCArgs(c.args[2:], dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: simulate-dmarc-policy: %v", err)
	}
	from := int64(0)
	if days > 0 {
		from = time.Now().UTC().AddDate(0, 0, -days).Unix()
	}
	recs, err := c.dir.ListDMARCSimulatorRecords(dd.ID, from, 0, 2000)
	if err != nil {
		log.Fatalf("hermex-admin: simulate-dmarc-policy: %v", err)
	}
	res := dmarctools.SimulatePolicy(opts, recs)
	if asJSON {
		printJSONOut(res)
		return
	}
	outf("domain=%s messages=%d pass_rate=%.1f%% recommended=%s record=%q\n", res.Domain, res.TotalMessages, res.PassRatePct, res.RecommendedPolicy, res.RecommendedRecord)
	for i := range res.Impacts {
		imp := res.Impacts[i]
		outf("  p=%-10s pass=%d fail=%d none=%d quarantine=%d reject=%d\n", imp.Policy, imp.Pass, imp.Fail, imp.None, imp.Quarantine, imp.Reject)
	}
}

func parseValidateSPFArgs(args []string) (string, bool, error) {
	record := ""
	asJSON := false
	for _, arg := range args {
		switch {
		case arg == "--json":
			asJSON = true
		case strings.HasPrefix(arg, "--record="):
			record = strings.TrimPrefix(arg, "--record=")
		default:
			return "", false, fmt.Errorf("unknown option %q", arg)
		}
	}
	if len(record) > 4096 {
		return "", false, fmt.Errorf("record exceeds 4096 bytes")
	}
	return record, asJSON, nil
}

func runValidateSPFCLI(c *cmdContext) {
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: validate-spf: %v", err)
	}
	record, asJSON, err := parseValidateSPFArgs(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: validate-spf: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := dmarctools.AnalyzeSPF(ctx, net.DefaultResolver, dd.Name, record)
	if asJSON {
		printJSONOut(res)
		return
	}
	outf("domain=%s valid=%t permerror=%t lookups=%d/10 void=%d/2 flattened=%q\n", res.Domain, res.Valid, res.PermError, res.LookupCount, res.VoidLookupCount, res.Flattened)
	for _, e := range res.Errors {
		outf("  error: %s\n", e)
	}
	for _, w := range res.Warnings {
		outf("  warn: %s\n", w)
	}
}

func runShowSPFFlattener(c *cmdContext) {
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: show-spf-flattener: %v", err)
	}
	asJSON, err := parseOptionalJSONArg(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: show-spf-flattener: %v", err)
	}
	fl, configured, err := c.dir.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: show-spf-flattener: %v", err)
	}
	if asJSON {
		printJSONOut(map[string]any{"flattener": fl, "configured": configured})
		return
	}
	outf("domain=%s configured=%t enabled=%t lookups=%d/10 drift=%t ip_hash=%s\n", dd.Name, configured, fl.Enabled, fl.LookupCount, fl.DriftDetected, fl.IPHash)
	for i := range fl.Chunks {
		outf("  TXT %s %s\n", fl.Chunks[i].Name, fl.Chunks[i].Value)
	}
}

func applySPFFlattenerFlag(fl *directory.DomainSPFFlattener, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--enabled="):
		fl.Enabled = parseBoolFlag(strings.TrimPrefix(arg, "--enabled="))
	case strings.HasPrefix(arg, "--source="):
		fl.SourceRecord = strings.TrimPrefix(arg, "--source=")
	case strings.HasPrefix(arg, "--interval="):
		return parseIntFlag(strings.TrimPrefix(arg, "--interval="), &fl.RefreshIntervalS)
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetSPFFlattener(c *cmdContext) {
	if len(c.args) < 3 {
		log.Fatal("hermex-admin: set-spf-flattener: specify at least one option")
	}
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-spf-flattener: %v", err)
	}
	fl, _, err := c.dir.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: set-spf-flattener: %v", err)
	}
	for _, arg := range c.args[2:] {
		if fErr := applySPFFlattenerFlag(&fl, arg); fErr != nil {
			log.Fatalf("hermex-admin: set-spf-flattener: %v", fErr)
		}
	}
	if len(fl.SourceRecord) > 4096 {
		log.Fatal("hermex-admin: set-spf-flattener: source record exceeds 4096 bytes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	populateFlattenedSPF(ctx, &fl)
	saved, err := c.dir.SetDomainSPFFlattener(fl, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: set-spf-flattener: %v", err)
	}
	outf("updated SPF flattener for %s: enabled=%t lookups=%d/10 chunks=%d\n", dd.Name, saved.Enabled, saved.LookupCount, len(saved.Chunks))
}

func populateFlattenedSPF(ctx context.Context, fl *directory.DomainSPFFlattener) {
	if !fl.Enabled && strings.TrimSpace(fl.SourceRecord) == "" {
		return
	}
	res := dmarctools.AnalyzeSPF(ctx, net.DefaultResolver, fl.Domain, fl.SourceRecord)
	fl.FlattenedRecord = res.Flattened
	fl.Chunks = res.Chunks
	fl.LookupCount = res.LookupCount
	fl.VoidLookupCount = res.VoidLookupCount
	fl.IPHash = res.IPHash
	fl.LastCheckedAt = time.Now().UTC().Unix()
	fl.LastError = strings.Join(res.Errors, "; ")
}

func runRefreshSPFFlattener(c *cmdContext) {
	dd, err := resolveCLIDomainDetail(c.dir, c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: refresh-spf-flattener: %v", err)
	}
	asJSON, err := parseOptionalJSONArg(c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: refresh-spf-flattener: %v", err)
	}
	cur, _, err := c.dir.GetDomainSPFFlattener(dd.ID, dd.Name)
	if err != nil {
		log.Fatalf("hermex-admin: refresh-spf-flattener: %v", err)
	}
	srv := admin.NewServer(c.dir, c.cfg, []byte("cli-local-dmarc-spf-key"))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	updated, drift, err := srv.RefreshSPFFlattener(ctx, cur, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: refresh-spf-flattener: %v", err)
	}
	if asJSON {
		printJSONOut(map[string]any{"flattener": updated, "drift_detected": drift})
		return
	}
	outf("refreshed SPF flattener for %s: lookups=%d/10 drift=%t ip_hash=%s\n", dd.Name, updated.LookupCount, drift, updated.IPHash)
}
