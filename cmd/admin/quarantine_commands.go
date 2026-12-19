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

	"hermex/internal/admin"
	"hermex/internal/atomicfile"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/quarantine"
	"hermex/internal/relay"
	"hermex/internal/zap"
)

type cliAVQuarantineExecutor struct {
	dir *directory.SQLDirectory
	cfg *config.Config
	fwd *mta.Forwarding
}

func newAVQuarantineExecutor(dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) admin.AVQuarantineExecutor {
	return &cliAVQuarantineExecutor{
		dir: dir,
		cfg: cfg,
		fwd: buildAdminForwarding(dir, cfg, logger),
	}
}

func (e *cliAVQuarantineExecutor) Preview(id int64) (quarantine.Preview, error) {
	return mta.PreviewAVQuarantine(e.dir, e.cfg.QuarantinePath, id)
}

func (e *cliAVQuarantineExecutor) LoadRaw(id int64) ([]byte, error) {
	return mta.ReadAVQuarantinePayload(e.dir, e.cfg.QuarantinePath, id)
}

func (e *cliAVQuarantineExecutor) Release(id int64, recipients []string, actor, reason string) (directory.QuarantineRecord, []string, error) {
	sp, err := relay.OpenMariaDB(e.cfg.RelayDSN())
	if err != nil {
		return directory.QuarantineRecord{}, nil, err
	}
	defer closeLogged("relay spool", sp)
	return mta.ReleaseAVQuarantine(e.dir, sp, e.fwd, e.dir, e.cfg.QuarantinePath, id, recipients, actor, reason, time.Now())
}

var quarantineExtraCommands = []command{
	{
		name: "show-av-quarantine", args: "<id>",
		note:    "inspect metadata, headers, and plain-text preview for an AV quarantine item",
		minArgs: 2, maxArgs: 2, run: runShowAVQuarantine,
	},
	{
		name: "download-av-quarantine", args: "<id> <out-file> [--format=zip|eml] [--password=P]",
		note:    "save quarantined payload as password-protected ZIP or raw .eml",
		minArgs: 3, maxArgs: 5, run: runDownloadAVQuarantine,
	},
	{
		name: "delete-av-quarantine", args: "<id>",
		note:    "permanently delete an AV quarantine item and its stored payload",
		minArgs: 2, maxArgs: 2, run: runDeleteAVQuarantine,
	},
	{
		name: "deny-av-quarantine-request", args: "<id> [--reason=TEXT]",
		note:    "deny an end-user release request for a held AV quarantine item",
		minArgs: 2, maxArgs: 3, run: runDenyAVQuarantineRequest,
	},
	{
		name:    "show-av-quarantine-settings",
		note:    "show global AV quarantine retention, user policy, and phishing settings",
		minArgs: 0, maxArgs: 0, run: runShowAVQuarantineSettings,
	},
	{
		name: "set-av-quarantine-settings", args: "[--retain-days=N] [--user-policy=admin_only|request_release] [--reporting-mailbox=ADDR] [--arf=on|off]",
		note:    "update global AV quarantine retention and user phishing reporting settings",
		minArgs: 1, maxArgs: 5, run: runSetAVQuarantineSettings,
	},
	{
		name: "set-domain-av-policy", args: "<domain> <inherit|admin_only|request_release>",
		note:    "set end-user AV quarantine visibility policy for one domain",
		minArgs: 3, maxArgs: 3, run: runSetDomainAVPolicy,
	},
	{
		name: "list-phishing-reports", args: "[--status=S] [--type=T] [--limit=N]",
		note:    "list user-submitted phishing, spam, and not-spam reports",
		minArgs: 1, maxArgs: 4, run: runListPhishingReports,
	},
	{
		name: "show-phishing-report", args: "<id>",
		note:    "inspect metadata and safe plain-text preview for a phishing report",
		minArgs: 2, maxArgs: 2, run: runShowPhishingReport,
	},
	{
		name: "decide-phishing-report", args: "<id> <status> [--note=TEXT] [--block-sender] [--retrain-bayes] [--zap] [--zap-action=A] [--zap-scope=S]",
		note:    "record triage decision and optional global blocklist/Bayes/ZAP remediation on a report",
		minArgs: 3, maxArgs: 9, run: runDecidePhishingReport,
	},
	{
		name: "delete-phishing-report", args: "<id>",
		note:    "delete a phishing report from the review queue",
		minArgs: 2, maxArgs: 2, run: runDeletePhishingReport,
	},
}

func init() {
	commands = append(commands, quarantineExtraCommands...)
}

func mustParsePositiveID(cmd, raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid ID %q", cmd, raw)
	}
	return id
}

func runShowAVQuarantine(c *cmdContext) {
	id := mustParsePositiveID("show-av-quarantine", c.args[1])
	rec, ok, err := c.dir.GetQuarantine(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-av-quarantine: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-av-quarantine: item %d not found", id)
	}
	exec := newAVQuarantineExecutor(c.dir, c.cfg, nil)
	prev, pErr := exec.Preview(id)
	out, mErr := json.MarshalIndent(map[string]any{
		"record":  rec,
		"preview": prev,
		"preview_error": func() string {
			if pErr != nil {
				return pErr.Error()
			}
			return ""
		}(),
	}, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: show-av-quarantine: %v", mErr)
	}
	outln(string(out))
}

func runDownloadAVQuarantine(c *cmdContext) {
	id := mustParsePositiveID("download-av-quarantine", c.args[1])
	outPath := c.args[2]
	format, password := "zip", ""
	for _, a := range c.args[3:] {
		if v, ok := strings.CutPrefix(a, "--format="); ok {
			format = strings.ToLower(strings.TrimSpace(v))
		} else if v, ok := strings.CutPrefix(a, "--password="); ok {
			password = v
		} else {
			log.Fatalf("hermex-admin: download-av-quarantine: unknown option %q", a)
		}
	}
	exec := newAVQuarantineExecutor(c.dir, c.cfg, nil)
	raw, err := exec.LoadRaw(id)
	if err != nil {
		log.Fatalf("hermex-admin: download-av-quarantine: %v", err)
	}
	data := raw
	if format == "zip" {
		data, err = quarantine.BuildEncryptedZip(fmt.Sprintf("quarantine-%d.eml", id), raw, password)
		if err != nil {
			log.Fatalf("hermex-admin: download-av-quarantine: %v", err)
		}
	} else if format != "eml" {
		log.Fatalf("hermex-admin: download-av-quarantine: unsupported format %q (want zip or eml)", format)
	}
	if wErr := atomicfile.WriteFile(outPath, data, 0o600); wErr != nil {
		log.Fatalf("hermex-admin: download-av-quarantine write: %v", wErr)
	}
	outf("quarantine item %d saved to %s (%s, %d bytes)\n", id, outPath, format, len(data))
}

func runDeleteAVQuarantine(c *cmdContext) {
	id := mustParsePositiveID("delete-av-quarantine", c.args[1])
	if _, ok, err := c.dir.GetQuarantine(id); err != nil {
		log.Fatalf("hermex-admin: delete-av-quarantine: %v", err)
	} else if !ok {
		log.Fatalf("hermex-admin: delete-av-quarantine: item %d not found", id)
	}
	if err := c.dir.DeleteQuarantine(id); err != nil {
		log.Fatalf("hermex-admin: delete-av-quarantine: %v", err)
	}
	if rmErr := os.Remove(c.cfg.QuarantinePath(id)); rmErr != nil && !os.IsNotExist(rmErr) {
		log.Fatalf("hermex-admin: delete-av-quarantine remove legacy file: %v", rmErr)
	}
	outf("quarantine item %d deleted\n", id)
}

func runDenyAVQuarantineRequest(c *cmdContext) {
	id := mustParsePositiveID("deny-av-quarantine-request", c.args[1])
	reason := ""
	if len(c.args) > 2 {
		if v, ok := strings.CutPrefix(c.args[2], "--reason="); ok {
			reason = v
		} else {
			log.Fatalf("hermex-admin: deny-av-quarantine-request: unknown option %q", c.args[2])
		}
	}
	won, err := c.dir.DenyAVQuarantineReleaseRequest(id, "cli", reason, time.Now().Unix())
	if err != nil {
		log.Fatalf("hermex-admin: deny-av-quarantine-request: %v", err)
	}
	if !won {
		log.Fatalf("hermex-admin: deny-av-quarantine-request: no pending request for item %d", id)
	}
	outf("quarantine release request %d denied\n", id)
}

func runShowAVQuarantineSettings(c *cmdContext) {
	cfg, err := c.dir.GetAVQuarantineSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-av-quarantine-settings: %v", err)
	}
	out, mErr := json.MarshalIndent(cfg, "", "  ")
	if mErr != nil {
		log.Fatalf("hermex-admin: show-av-quarantine-settings: %v", mErr)
	}
	outln(string(out))
}

func runSetAVQuarantineSettings(c *cmdContext) {
	cfg, err := c.dir.GetAVQuarantineSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-av-quarantine-settings: %v", err)
	}
	for _, a := range c.args[1:] {
		if err := applyAVSettingsFlag(&cfg, a); err != nil {
			log.Fatalf("hermex-admin: set-av-quarantine-settings: %v", err)
		}
	}
	if err := c.dir.SetAVQuarantineSettings(cfg); err != nil {
		log.Fatalf("hermex-admin: set-av-quarantine-settings: %v", err)
	}
	outf("av quarantine settings saved (retain_days=%d, user_av_policy=%s, reporting_mailbox=%s, arf=%v)\n",
		cfg.RetainDays, cfg.UserAVPolicy, cfg.PhishingReportingMailbox, cfg.PhishingARFEnabled)
}

func applyAVSettingsFlag(cfg *directory.AVQuarantineSettings, arg string) error {
	if v, ok := strings.CutPrefix(arg, "--retain-days="); ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("invalid --retain-days %q", v)
		}
		cfg.RetainDays = n
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--user-policy="); ok {
		cfg.UserAVPolicy = strings.TrimSpace(v)
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--reporting-mailbox="); ok {
		cfg.PhishingReportingMailbox = strings.TrimSpace(v)
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--arf="); ok {
		cfg.PhishingARFEnabled = v == "on" || v == "true" || v == "1"
		return nil
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runSetDomainAVPolicy(c *cmdContext) {
	pol := strings.TrimSpace(c.args[2])
	if pol == "inherit" {
		pol = ""
	}
	if err := c.dir.SetDomainAVUserPolicy(c.args[1], pol); err != nil {
		log.Fatalf("hermex-admin: set-domain-av-policy: %v", err)
	}
	outf("domain %s av_user_policy set to %q\n", c.args[1], pol)
}

func runListPhishingReports(c *cmdContext) {
	f := directory.PhishingReportFilter{All: true, Limit: 200}
	for _, a := range c.args[1:] {
		if v, ok := strings.CutPrefix(a, "--status="); ok {
			f.Status = v
		} else if v, ok := strings.CutPrefix(a, "--type="); ok {
			f.Type = v
		} else if v, ok := strings.CutPrefix(a, "--limit="); ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				f.Limit = n
			}
		} else {
			log.Fatalf("hermex-admin: list-phishing-reports: unknown option %q", a)
		}
	}
	rows, err := c.dir.ListPhishingReports(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-phishing-reports: %v", err)
	}
	if len(rows) == 0 {
		outln("no phishing reports found")
		return
	}
	outf("%-6s %-10s %-24s %-24s %-18s %s\n", "ID", "TYPE", "REPORTER", "SENDER", "STATUS", "SUBJECT")
	for _, r := range rows {
		outf("%-6d %-10s %-24s %-24s %-18s %s\n", r.ID, r.ReportType, r.Reporter, r.MailFrom, r.Status, r.Subject)
	}
}

func runShowPhishingReport(c *cmdContext) {
	id := mustParsePositiveID("show-phishing-report", c.args[1])
	rep, ok, err := c.dir.GetPhishingReport(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-phishing-report: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: show-phishing-report: report %d not found", id)
	}
	raw, hasRaw, err := c.dir.GetPhishingReportRaw(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-phishing-report raw: %v", err)
	}
	var prev quarantine.Preview
	if hasRaw {
		prev = quarantine.InspectRaw(raw)
	}
	out, err := json.MarshalIndent(map[string]any{"report": rep, "has_raw": hasRaw, "preview": prev}, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: show-phishing-report: %v", err)
	}
	outln(string(out))
}

type decidePhishingOpts struct {
	note       string
	block      bool
	retrain    bool
	triggerZAP bool
	zapAction  string
	zapScope   string
}

func runDecidePhishingReport(c *cmdContext) {
	id := mustParsePositiveID("decide-phishing-report", c.args[1])
	status := strings.TrimSpace(c.args[2])
	opts, oErr := parseDecidePhishingOpts(c.args[3:])
	if oErr != nil {
		log.Fatalf("hermex-admin: decide-phishing-report: %v", oErr)
	}
	rep, found, err := c.dir.GetPhishingReport(id)
	if err != nil {
		log.Fatalf("hermex-admin: decide-phishing-report: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: decide-phishing-report: report %d not found", id)
	}
	won, err := c.dir.DecidePhishingReport(id, status, "cli", opts.note, time.Now().Unix())
	if err != nil || !won {
		log.Fatalf("hermex-admin: decide-phishing-report: %v", err)
	}
	applyPhishingDecisionFollowup(c.dir, rep.MailFrom, opts.block, opts.retrain)
	if opts.triggerZAP {
		runPhishingReportZAPCLI(c, rep, opts.zapAction, opts.zapScope)
	}
	outf("phishing report %d updated to %s\n", id, status)
}

func parseDecidePhishingOpts(args []string) (decidePhishingOpts, error) {
	var opts decidePhishingOpts
	for i := range args {
		if err := applyDecidePhishingOpt(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyDecidePhishingOpt(opts *decidePhishingOpts, arg string) error {
	if v, ok := strings.CutPrefix(arg, "--note="); ok {
		opts.note = v
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--zap-action="); ok {
		opts.zapAction = strings.TrimSpace(v)
		return nil
	}
	if v, ok := strings.CutPrefix(arg, "--zap-scope="); ok {
		opts.zapScope = strings.TrimSpace(v)
		return nil
	}
	switch arg {
	case "--block-sender":
		opts.block = true
	case "--retrain-bayes":
		opts.retrain = true
	case "--zap":
		opts.triggerZAP = true
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runPhishingReportZAPCLI(c *cmdContext, rep directory.PhishingReport, action, scope string) {
	act, sc := resolvePhishingZAPActionScope(action, scope)
	crit := buildPhishingZAPCriteria(c.dir, rep)
	mgr := newCLIZAPManager(c)
	job, items, zErr := mgr.RunJob(context.Background(), zap.RunRequest{
		TriggerType: directory.ZAPTriggerPhishingReport, SourceReportID: rep.ID,
		Action: act, ScopeType: sc, ScopeDomainID: rep.DomainID,
		Criteria: crit, Reason: fmt.Sprintf("Phishing report #%d", rep.ID), RequestedBy: "cli",
	})
	if zErr != nil {
		log.Fatalf("hermex-admin: decide-phishing-report zap: %v", zErr)
	}
	outf("triggered zap job #%d status=%s matched=%d purged=%d items=%d\n", job.ID, job.Status, job.MessagesMatched, job.MessagesPurged, len(items))
}

func resolvePhishingZAPActionScope(action, scope string) (string, string) {
	act := strings.ToLower(strings.TrimSpace(action))
	if !directory.ValidZAPAction(act) {
		act = directory.ZAPActionQuarantine
	}
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" || sc == directory.ZAPScopeDomain {
		return act, directory.ZAPScopeDomain
	}
	return act, directory.ZAPScopeAll
}

func buildPhishingZAPCriteria(dir *directory.SQLDirectory, rep directory.PhishingReport) directory.ZAPCriteria {
	crit := directory.ZAPCriteria{IncludeDeleted: true}
	if msgID := strings.TrimSpace(rep.MessageIDHdr); msgID != "" {
		crit.MessageIDs = []string{msgID}
	} else if sender := strings.TrimSpace(rep.MailFrom); sender != "" {
		crit.Senders = []string{sender}
	}
	if raw, hasRaw, err := dir.GetPhishingReportRaw(rep.ID); err == nil && hasRaw {
		crit.AttachmentSHA = objectstore.ExtractAttachmentSHA256s(raw)
	}
	if rep.SHA256 != "" && len(crit.MessageIDs) == 0 && len(crit.AttachmentSHA) == 0 {
		crit.MessageSHA256 = []string{rep.SHA256}
	}
	return crit
}

func applyPhishingDecisionFollowup(dir *directory.SQLDirectory, mailFrom string, block, retrain bool) {
	if block && mailFrom != "" && directory.ValidateAccessPattern(mailFrom) == nil {
		if sErr := dir.SetSenderRule(strings.ToLower(strings.TrimSpace(mailFrom)), directory.SenderBlock); sErr != nil {
			log.Fatalf("hermex-admin: decide-phishing-report block sender: %v", sErr)
		}
	}
	if retrain {
		if _, tErr := dir.CreateTask("bayes-retrain", "", "cli"); tErr != nil {
			log.Fatalf("hermex-admin: decide-phishing-report retrain: %v", tErr)
		}
	}
}

func runDeletePhishingReport(c *cmdContext) {
	id := mustParsePositiveID("delete-phishing-report", c.args[1])
	ok, err := c.dir.DeletePhishingReport(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-phishing-report: %v", err)
	}
	if !ok {
		log.Fatalf("hermex-admin: delete-phishing-report: report %d not found", id)
	}
	outf("phishing report %d deleted\n", id)
}
