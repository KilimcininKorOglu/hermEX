package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/mailflow"
	"hermex/internal/objectstore"
)

var mailflowCommands = []command{
	{
		name:    "simulate-mail-flow",
		args:    "[--eml=<file>] [--from=<addr>] [--from-header=<val>] [--to=<a,b>] [--cc=<a,b>] [--subject=<text>] [--body=<text>] [--auth-user=<addr>] [--direction=auto|inbound|outbound|internal] [--client-ip=<ip>] [--helo=<host>] [--spf=<res>] [--dkim=<res>] [--dmarc=<res>] [--dmarc-policy=<pol>] [--dnsbl] [--uribl] [--live-dns] [--json]",
		note:    "run a dry-run mail flow simulation without delivering or modifying state",
		minArgs: 1, maxArgs: 20,
		run: runSimulateMailFlow,
	},
}

func init() {
	commands = append(commands, mailflowCommands...)
}

type simCLIOptions struct {
	emlPath string
	jsonOut bool
	request mailflow.SimulateRequest
}

func parseSimulateMailFlowArgs(args []string) (simCLIOptions, error) {
	var opts simCLIOptions
	for i := range args {
		if err := applyOneSimCLIFlag(args[i], &opts); err != nil {
			return opts, err
		}
	}
	if opts.emlPath != "" {
		raw, err := os.ReadFile(opts.emlPath)
		if err != nil {
			return opts, err
		}
		if len(raw) > mailflow.MaxRawBytes {
			return opts, fmt.Errorf("eml file exceeds %d bytes", mailflow.MaxRawBytes)
		}
		opts.request.Raw = string(raw)
	}
	return opts, nil
}

func applyOneSimCLIFlag(arg string, opts *simCLIOptions) error {
	if applySimCLIBoolFlag(arg, opts) {
		return nil
	}
	if applySimCLIMsgFlag(arg, &opts.request) {
		return nil
	}
	if applySimCLIAuthFlag(arg, opts) {
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applySimCLIBoolFlag(arg string, opts *simCLIOptions) bool {
	switch arg {
	case "--json":
		opts.jsonOut = true
	case "--live-dns":
		opts.request.RunDNSChecks = true
	case "--dnsbl":
		opts.request.SimulatedDNSBL = true
	case "--uribl":
		opts.request.SimulatedURIBL = true
	default:
		return false
	}
	return true
}

func applySimCLIMsgFlag(arg string, req *mailflow.SimulateRequest) bool {
	pairs := []struct {
		prefix string
		dst    *string
	}{
		{"--from=", &req.From},
		{"--from-header=", &req.FromHeader},
		{"--subject=", &req.Subject},
		{"--body=", &req.Body},
		{"--auth-user=", &req.AuthUser},
		{"--direction=", &req.Direction},
		{"--client-ip=", &req.ClientIP},
		{"--helo=", &req.HeloName},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			*pairs[i].dst = v
			return true
		}
	}
	if v, ok := strings.CutPrefix(arg, "--to="); ok {
		req.Recipients = splitCommaAddrs(v)
		return true
	}
	if v, ok := strings.CutPrefix(arg, "--cc="); ok {
		req.Cc = splitCommaAddrs(v)
		return true
	}
	return false
}

func applySimCLIAuthFlag(arg string, opts *simCLIOptions) bool {
	pairs := []struct {
		prefix string
		dst    *string
	}{
		{"--eml=", &opts.emlPath},
		{"--spf=", &opts.request.SimulatedSPF},
		{"--dkim=", &opts.request.SimulatedDKIM},
		{"--dmarc=", &opts.request.SimulatedDMARC},
		{"--dmarc-policy=", &opts.request.SimulatedPolicy},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			*pairs[i].dst = v
			return true
		}
	}
	return false
}

func splitCommaAddrs(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func runSimulateMailFlow(c *cmdContext) {
	opts, err := parseSimulateMailFlowArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: simulate-mail-flow: %v", err)
	}
	deps := mailflow.Deps{
		Dir:         c.dir,
		Hostname:    c.cfg.Hostname,
		LoadBayes:   func() (*antispam.BayesModel, error) { return loadCLIBayesModel(c) },
		LoadSARules: func() (*antispam.SARuleSet, string, error) { return loadCLISARules(c) },
		OpenStore:   objectstore.OpenExisting,
		Now:         time.Now,
	}
	res, err := mailflow.Simulate(context.Background(), deps, opts.request)
	if err != nil {
		log.Fatalf("hermex-admin: simulate-mail-flow: %v", err)
	}
	if opts.jsonOut {
		raw, mErr := json.MarshalIndent(res, "", "  ")
		if mErr != nil {
			log.Fatalf("hermex-admin: simulate-mail-flow: %v", mErr)
		}
		outln(string(raw))
		return
	}
	printMailFlowSimulation(res)
}

func printMailFlowSimulation(res mailflow.SimulateResponse) {
	outf("DRY-RUN direction=%s final_action=%s score=%d/%d bayes=%.2f sa=%.1f\n",
		res.Direction, res.FinalAction, res.Antispam.Score, res.Antispam.Threshold, res.Antispam.BayesProb, res.Antispam.SAScore)
	outf("\n%-18s %-8s %s\n", "STAGE", "STATUS", "SUMMARY")
	for i := range res.Steps {
		outf("%-18s %-8s %s\n", res.Steps[i].Stage, res.Steps[i].Status, res.Steps[i].Summary)
	}
	if len(res.Outcomes) > 0 {
		outf("\n%-30s %-16s %-16s %s\n", "RECIPIENT", "ROUTE", "FOLDER", "ACTION")
		for i := range res.Outcomes {
			outf("%-30s %-16s %-16s %s\n", res.Outcomes[i].Address, res.Outcomes[i].RouteKind, res.Outcomes[i].FinalFolder, res.Outcomes[i].Action)
		}
	}
	if len(res.Egress) > 0 {
		outf("\n%-24s %-16s %s\n", "EGRESS DOMAIN", "MODE", "TARGET")
		for i := range res.Egress {
			target := res.Egress[i].PoolName
			if target == "" {
				target = res.Egress[i].GatewayHost
			}
			outf("%-24s %-16s %s\n", res.Egress[i].Domain, res.Egress[i].Mode, target)
		}
	}
	if len(res.Warnings) > 0 {
		outf("\nWARNINGS:\n")
		for i := range res.Warnings {
			outf("- %s\n", res.Warnings[i])
		}
	}
}

func loadCLIBayesModel(c *cmdContext) (*antispam.BayesModel, error) {
	raw, meta, found, err := c.dir.GetAntispamArtifact(directory.AntispamArtifactBayesModel)
	if err != nil {
		return nil, err
	}
	if found && meta.Kind != "" {
		return antispam.LoadBayesModel(bytes.NewReader(raw))
	}
	return antispam.LoadModelFile(c.cfg.AntispamModelPath())
}

func loadCLISARules(c *cmdContext) (*antispam.SARuleSet, string, error) {
	raw, meta, found, err := c.dir.GetAntispamArtifact(directory.AntispamArtifactSARules)
	if err != nil {
		return nil, "", err
	}
	if found && meta.Kind != "" {
		return antispam.ParseSARules(string(raw)), "mariadb/antispam_artifacts", nil
	}
	live, err := antispam.LoadRulesFile(c.cfg.AntispamRulesPath())
	if err != nil {
		return nil, "", err
	}
	if live != nil {
		return live, "data_dir/" + antispam.RulesFileName, nil
	}
	return antispam.EmbeddedRules(), "antispam.embeddedBaseline", nil
}
