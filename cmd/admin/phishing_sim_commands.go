package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/phishsim"
)

var phishingSimCommands = []command{
	{
		name:    "list-phishing-sim-templates",
		args:    "[--json]",
		note:    "list built-in and custom phishing simulation templates",
		minArgs: 1, maxArgs: 2,
		run: runListPhishSimTemplates,
	},
	{
		name:    "create-phishing-sim-template",
		args:    "--name=<name> --mode=link_click|credential_harvest --subject=<subj> --sender-email=<addr> [--sender-name=<name>] [--lang=en|tr] [--scope=global|org|domain] [--scope-id=<id>] [--html=<file>] [--text=<file>] [--training-title=<t>] [--training-body=<b>] [--red-flags=<a,b>] [--json]",
		note:    "create a custom phishing simulation template",
		minArgs: 5, maxArgs: 15,
		run: runCreatePhishSimTemplate,
	},
	{
		name:    "delete-phishing-sim-template",
		args:    "<id>",
		note:    "delete a custom phishing simulation template by ID",
		minArgs: 2, maxArgs: 2,
		run: runDeletePhishSimTemplate,
	},
	{
		name:    "list-phishing-sim-campaigns",
		args:    "[--json]",
		note:    "list phishing simulation awareness campaigns",
		minArgs: 1, maxArgs: 2,
		run: runListPhishSimCampaigns,
	},
	{
		name:    "create-phishing-sim-campaign",
		args:    "--name=<name> --template-id=<id> --scope=org|domain --scope-id=<id> --target-type=domain|group|users [--target-value=<val>] [--targets=<a,b>] [--base-url=<url>] [--lang=en|tr] [--schedule-at=<unix>] [--expires-at=<unix>] [--json]",
		note:    "create a draft or scheduled phishing simulation campaign",
		minArgs: 6, maxArgs: 13,
		run: runCreatePhishSimCampaign,
	},
	{
		name:    "launch-phishing-sim-campaign",
		args:    "<id> [--json]",
		note:    "deliver a draft or scheduled phishing simulation campaign directly to scoped mailboxes",
		minArgs: 2, maxArgs: 3,
		run: runLaunchPhishSimCampaign,
	},
	{
		name:    "cancel-phishing-sim-campaign",
		args:    "<id>",
		note:    "cancel a draft, scheduled, or running phishing simulation campaign",
		minArgs: 2, maxArgs: 2,
		run: runCancelPhishSimCampaign,
	},
	{
		name:    "phishing-sim-metrics",
		args:    "<id> [--json]",
		note:    "show delivery, click, submit, and Report Phishing metrics for a campaign",
		minArgs: 2, maxArgs: 3,
		run: runPhishSimMetrics,
	},
}

func init() {
	commands = append(commands, phishingSimCommands...)
}

func runListPhishSimTemplates(c *cmdContext) {
	jsonOut := parseOptionalJSONFlag("list-phishing-sim-templates", c.args[1:])
	list, err := c.dir.ListPhishingSimTemplates()
	if err != nil {
		log.Fatalf("hermex-admin: list-phishing-sim-templates: %v", err)
	}
	if jsonOut {
		printPhishSimJSON(list)
		return
	}
	outf("%-4s %-34s %-19s %-5s %-8s %s\n", "ID", "NAME", "MODE", "LANG", "BUILTIN", "SCOPE")
	for i := range list {
		t := list[i]
		outf("%-4d %-34s %-19s %-5s %-8t %s:%d\n", t.ID, t.Name, t.Mode, t.Lang, t.IsBuiltin, t.ScopeType, t.ScopeID)
	}
}

func runCreatePhishSimTemplate(c *cmdContext) {
	tpl, jsonOut, err := parsePhishSimTemplateFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-phishing-sim-template: %v", err)
	}
	tpl.CreatedBy = "cli"
	saved, sErr := c.dir.CreatePhishingSimTemplate(tpl)
	if sErr != nil {
		log.Fatalf("hermex-admin: create-phishing-sim-template: %v", sErr)
	}
	if jsonOut {
		printPhishSimJSON(saved)
		return
	}
	outf("created phishing simulation template #%d (%s)\n", saved.ID, saved.Name)
}

func parsePhishSimTemplateFlags(args []string) (directory.PhishingSimTemplate, bool, error) {
	tpl := directory.PhishingSimTemplate{
		Mode: directory.PhishingSimModeLinkClick, Lang: "en",
		ScopeType: directory.PhishingSimScopeGlobal,
	}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyPhishSimTemplateFlag(args[i], &tpl); err != nil {
			return tpl, false, err
		}
	}
	tpl = directory.NormalizePhishingSimTemplate(tpl)
	return tpl, jsonOut, directory.ValidatePhishingSimTemplate(tpl)
}

func applyPhishSimTemplateFlag(arg string, tpl *directory.PhishingSimTemplate) error {
	if handled, err := applyPhishSimTplTextFlag(arg, tpl); handled {
		return err
	}
	if handled, err := applyPhishSimTplMetaFlag(arg, tpl); handled {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyPhishSimTplTextFlag(arg string, tpl *directory.PhishingSimTemplate) (bool, error) {
	if v, ok := strings.CutPrefix(arg, "--html="); ok {
		raw, err := os.ReadFile(v) // #nosec G304 -- operator-supplied CLI template path
		if err != nil {
			return true, err
		}
		tpl.HTMLBody = string(raw)
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--text="); ok {
		raw, err := os.ReadFile(v) // #nosec G304 -- operator-supplied CLI template path
		if err != nil {
			return true, err
		}
		tpl.TextBody = string(raw)
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--red-flags="); ok {
		tpl.RedFlags = splitCommaAddrs(v)
		return true, nil
	}
	return false, nil
}

func applyPhishSimTplMetaFlag(arg string, tpl *directory.PhishingSimTemplate) (bool, error) {
	if v, ok := strings.CutPrefix(arg, "--scope-id="); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return true, fmt.Errorf("invalid --scope-id %q", v)
		}
		tpl.ScopeID = n
		return true, nil
	}
	pairs := []struct {
		prefix string
		dst    *string
	}{
		{"--name=", &tpl.Name},
		{"--mode=", &tpl.Mode},
		{"--lang=", &tpl.Lang},
		{"--sender-name=", &tpl.SenderName},
		{"--sender-email=", &tpl.SenderEmail},
		{"--subject=", &tpl.Subject},
		{"--training-title=", &tpl.TrainingTitle},
		{"--training-body=", &tpl.TrainingBody},
		{"--scope=", &tpl.ScopeType},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			*pairs[i].dst = v
			return true, nil
		}
	}
	return false, nil
}

func runDeletePhishSimTemplate(c *cmdContext) {
	id := mustParsePositiveID("delete-phishing-sim-template", c.args[1])
	ok, err := c.dir.DeletePhishingSimTemplate(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-phishing-sim-template: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-phishing-sim-template: template %d not found", id)
	}
	outf("deleted phishing simulation template #%d\n", id)
}

func runListPhishSimCampaigns(c *cmdContext) {
	jsonOut := parseOptionalJSONFlag("list-phishing-sim-campaigns", c.args[1:])
	list, err := c.dir.ListPhishingSimCampaigns()
	if err != nil {
		log.Fatalf("hermex-admin: list-phishing-sim-campaigns: %v", err)
	}
	if jsonOut {
		printPhishSimJSON(list)
		return
	}
	outf("%-4s %-24s %-12s %-8s %-10s %s\n", "ID", "NAME", "SCOPE", "TARGET", "STATUS", "SENT/TOTAL")
	for i := range list {
		camp := list[i]
		outf("%-4d %-24s %-12s %-8s %-10s %d/%d\n",
			camp.ID, camp.Name, fmt.Sprintf("%s:%d", camp.ScopeType, camp.ScopeID), camp.TargetType, camp.Status, camp.SentCount, camp.TotalTargets)
	}
}

func runCreatePhishSimCampaign(c *cmdContext) {
	camp, jsonOut, err := parsePhishSimCampaignFlags(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: create-phishing-sim-campaign: %v", err)
	}
	camp.CreatedBy = "cli"
	saved, sErr := c.dir.CreatePhishingSimCampaign(camp)
	if sErr != nil {
		log.Fatalf("hermex-admin: create-phishing-sim-campaign: %v", sErr)
	}
	if jsonOut {
		printPhishSimJSON(saved)
		return
	}
	outf("created phishing simulation campaign #%d (%s) status=%s\n", saved.ID, saved.Name, saved.Status)
}

func parsePhishSimCampaignFlags(args []string) (directory.PhishingSimCampaign, bool, error) {
	camp := directory.PhishingSimCampaign{Lang: "en", TargetType: directory.PhishingSimTargetDomain}
	jsonOut := false
	for i := range args {
		if args[i] == "--json" {
			jsonOut = true
			continue
		}
		if err := applyPhishSimCampaignFlag(args[i], &camp); err != nil {
			return camp, false, err
		}
	}
	camp = directory.NormalizePhishingSimCampaign(camp)
	return camp, jsonOut, directory.ValidatePhishingSimCampaign(camp)
}

func applyPhishSimCampaignFlag(arg string, camp *directory.PhishingSimCampaign) error {
	if handled := applyPhishSimCampStringFlag(arg, camp); handled {
		return nil
	}
	if handled, err := applyPhishSimCampIntFlag(arg, camp); handled {
		return err
	}
	return fmt.Errorf("unknown option %q", arg)
}

func applyPhishSimCampStringFlag(arg string, camp *directory.PhishingSimCampaign) bool {
	pairs := []struct {
		prefix string
		dst    *string
	}{
		{"--name=", &camp.Name},
		{"--scope=", &camp.ScopeType},
		{"--target-type=", &camp.TargetType},
		{"--target-value=", &camp.TargetValue},
		{"--base-url=", &camp.BaseURL},
		{"--lang=", &camp.Lang},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			*pairs[i].dst = v
			return true
		}
	}
	if v, ok := strings.CutPrefix(arg, "--targets="); ok {
		camp.TargetUsers = splitCommaAddrs(v)
		return true
	}
	return false
}

func applyPhishSimCampIntFlag(arg string, camp *directory.PhishingSimCampaign) (bool, error) {
	pairs := []struct {
		prefix string
		dst    *int64
	}{
		{"--template-id=", &camp.TemplateID},
		{"--scope-id=", &camp.ScopeID},
		{"--schedule-at=", &camp.ScheduledAt},
		{"--expires-at=", &camp.ExpiresAt},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return true, fmt.Errorf("invalid integer for %s: %q", pairs[i].prefix, v)
			}
			*pairs[i].dst = n
			return true, nil
		}
	}
	return false, nil
}

func runLaunchPhishSimCampaign(c *cmdContext) {
	id := mustParsePositiveID("launch-phishing-sim-campaign", c.args[1])
	jsonOut := parseOptionalJSONFlag("launch-phishing-sim-campaign", c.args[2:])
	deps := phishsim.Deps{
		Store:       c.dir,
		Deliver:     newPhishingSimDeliverer(c.dir),
		DefaultHost: c.cfg.ServerHostname(),
		Now:         time.Now,
	}
	res, err := phishsim.LaunchCampaign(context.Background(), deps, id)
	if err != nil {
		log.Fatalf("hermex-admin: launch-phishing-sim-campaign: %v", err)
	}
	if jsonOut {
		printPhishSimJSON(res)
		return
	}
	outf("launched campaign #%d total=%d sent=%d failed=%d\n", res.CampaignID, res.TotalTargets, res.SentCount, res.FailedCount)
}

func runCancelPhishSimCampaign(c *cmdContext) {
	id := mustParsePositiveID("cancel-phishing-sim-campaign", c.args[1])
	ok, err := c.dir.CancelPhishingSimCampaign(id, time.Now().UTC().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: cancel-phishing-sim-campaign: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: cancel-phishing-sim-campaign: campaign %d not cancellable or not found", id)
	}
	outf("cancelled phishing simulation campaign #%d\n", id)
}

func runPhishSimMetrics(c *cmdContext) {
	id := mustParsePositiveID("phishing-sim-metrics", c.args[1])
	jsonOut := parseOptionalJSONFlag("phishing-sim-metrics", c.args[2:])
	m, found, err := c.dir.GetPhishingSimMetrics(id)
	if err != nil {
		log.Fatalf("hermex-admin: phishing-sim-metrics: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: phishing-sim-metrics: campaign %d not found", id)
	}
	if jsonOut {
		printPhishSimJSON(m)
		return
	}
	outf("campaign #%d (%s) status=%s delivered=%d/%d clicked=%d (%.1f%%) submitted=%d (%.1f%%) reported=%d (%.1f%%)\n",
		m.CampaignID, m.CampaignName, m.Status, m.DeliveredCount, m.TotalTargets,
		m.ClickedCount, m.ClickRatePct, m.SubmittedCount, m.SubmitRatePct, m.ReportedCount, m.ReportRatePct)
}

func printPhishSimJSON(v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: marshal json: %v", err)
	}
	outln(string(raw))
}
