package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/mta"
)

var quotaWarningCommands = []command{
	{name: "list-quota-warning-policies", args: "[--scope=org|domain] [--scope-id=]", note: "list org- or domain-level quota warning overrides", minArgs: 1, maxArgs: 3, run: runListQuotaWarningPolicies},
	{name: "set-quota-warning-policy", args: "<org|domain> <scope-id> [--enabled=true|false] [--thresholds=80,90,95] [--cooldown-hours=] [--notify-admin=true|false] [--admin-threshold=50..100] [--admin-email=]", note: "create or update a scoped quota warning override", minArgs: 3, maxArgs: 9, run: runSetQuotaWarningPolicy},
	{name: "delete-quota-warning-policy", args: "<org|domain> <scope-id>", note: "delete a scoped quota warning override", minArgs: 3, maxArgs: 3, run: runDeleteQuotaWarningPolicy},
	{name: "list-quota-warning-states", args: "[--domain=] [--min-threshold=] [--limit=]", note: "list active mailbox quota warning states", minArgs: 1, maxArgs: 4, run: runListQuotaWarningStates},
	{name: "run-quota-warning-sweep", note: "run an immediate quota warning scan across mailboxes", minArgs: 0, maxArgs: 0, run: runQuotaWarningSweepCLI},
	{name: "reset-quota-warning-state", args: "<email>", note: "clear stored quota warning state for one mailbox", minArgs: 2, maxArgs: 2, run: runResetQuotaWarningState},
}

func init() {
	commands = append(commands, quotaWarningCommands...)
}

func runListQuotaWarningPolicies(c *cmdContext) {
	scope := ""
	var scopeID int64
	for i := 1; i < len(c.args); i++ {
		k, v, ok := strings.Cut(c.args[i], "=")
		if !ok {
			log.Fatalf("hermex-admin: list-quota-warning-policies: invalid option %q", c.args[i])
		}
		switch k {
		case "--scope":
			scope = v
		case "--scope-id":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				log.Fatalf("hermex-admin: list-quota-warning-policies: %v", err)
			}
			scopeID = n
		}
	}
	rows, err := c.dir.ListQuotaWarningPolicies(scope, scopeID)
	if err != nil {
		log.Fatalf("hermex-admin: list-quota-warning-policies: %v", err)
	}
	for _, p := range rows {
		outf("%s/%d enabled=%t thresholds=%s cooldown_hours=%d notify_admin=%t admin_threshold=%d admin_email=%q\n",
			p.ScopeType, p.ScopeID, p.Enabled, directory.FormatQuotaWarnThresholds(p.Thresholds),
			p.CooldownHours, p.NotifyAdmin, p.AdminThresholdPct, p.AdminEmail)
	}
}

func parseQuotaPolicyCLIFlags(args []string, p *directory.QuotaWarningPolicy) error {
	for i := range args {
		k, v, ok := strings.Cut(args[i], "=")
		if !ok {
			return fmt.Errorf("invalid option %q", args[i])
		}
		if err := applyQuotaPolicyCLIFlag(k, v, p); err != nil {
			return err
		}
	}
	return directory.ValidateQuotaWarningPolicy(*p)
}

func applyQuotaPolicyCLIFlag(k, v string, p *directory.QuotaWarningPolicy) error {
	if handled, err := applyQuotaPolicyBoolFlag(k, v, p); handled {
		return err
	}
	if handled, err := applyQuotaPolicyIntFlag(k, v, p); handled {
		return err
	}
	switch k {
	case "--thresholds":
		thr, err := directory.ParseQuotaWarnThresholds(v)
		if err != nil || len(thr) == 0 {
			return fmt.Errorf("invalid thresholds %q", v)
		}
		p.Thresholds = thr
	case "--admin-email":
		p.AdminEmail = strings.TrimSpace(v)
	default:
		return fmt.Errorf("unknown option %q", k)
	}
	return nil
}

func applyQuotaPolicyBoolFlag(k, v string, p *directory.QuotaWarningPolicy) (bool, error) {
	dst := map[string]*bool{"--enabled": &p.Enabled, "--notify-admin": &p.NotifyAdmin}[k]
	if dst == nil {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return true, err
	}
	*dst = b
	return true, nil
}

func applyQuotaPolicyIntFlag(k, v string, p *directory.QuotaWarningPolicy) (bool, error) {
	dst := map[string]*int{"--cooldown-hours": &p.CooldownHours, "--admin-threshold": &p.AdminThresholdPct}[k]
	if dst == nil {
		return false, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return true, err
	}
	*dst = n
	return true, nil
}

func runSetQuotaWarningPolicy(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	scopeID, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: set-quota-warning-policy: %v", err)
	}
	pol := directory.QuotaWarningPolicy{
		ScopeType: scope, ScopeID: scopeID, Enabled: true,
		Thresholds: directory.DefaultQuotaWarnThresholds(), CooldownHours: 24,
		AdminThresholdPct: 95, UpdatedBy: "cli",
	}
	if err := parseQuotaPolicyCLIFlags(c.args[3:], &pol); err != nil {
		log.Fatalf("hermex-admin: set-quota-warning-policy: %v", err)
	}
	saved, err := c.dir.UpsertQuotaWarningPolicy(pol)
	if err != nil {
		log.Fatalf("hermex-admin: set-quota-warning-policy: %v", err)
	}
	outf("saved quota warning policy %s/%d thresholds=%s\n", saved.ScopeType, saved.ScopeID, directory.FormatQuotaWarnThresholds(saved.Thresholds))
}

func runDeleteQuotaWarningPolicy(c *cmdContext) {
	scope := strings.ToLower(c.args[1])
	scopeID, err := strconv.ParseInt(c.args[2], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: delete-quota-warning-policy: %v", err)
	}
	deleted, err := c.dir.DeleteQuotaWarningPolicy(scope, scopeID)
	if err != nil {
		log.Fatalf("hermex-admin: delete-quota-warning-policy: %v", err)
	}
	if !deleted {
		log.Fatalf("hermex-admin: delete-quota-warning-policy: policy not found")
	}
	outf("deleted quota warning policy %s/%d\n", scope, scopeID)
}

func runListQuotaWarningStates(c *cmdContext) {
	dom := ""
	minThr, limit := 0, 100
	for i := 1; i < len(c.args); i++ {
		k, v, ok := strings.Cut(c.args[i], "=")
		if !ok {
			log.Fatalf("hermex-admin: list-quota-warning-states: invalid option %q", c.args[i])
		}
		switch k {
		case "--domain":
			dom = v
		case "--min-threshold":
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: list-quota-warning-states: %v", err)
			}
			minThr = n
		case "--limit":
			n, err := strconv.Atoi(v)
			if err != nil {
				log.Fatalf("hermex-admin: list-quota-warning-states: %v", err)
			}
			limit = n
		}
	}
	rows, err := c.dir.ListQuotaWarningStates(dom, minThr, limit)
	if err != nil {
		log.Fatalf("hermex-admin: list-quota-warning-states: %v", err)
	}
	for _, st := range rows {
		outf("%s tier=%d%% usage=%d%% (%d/%d) warnings=%d admin_tier=%d%%\n",
			st.UserEmail, st.LastThresholdPct, st.LastPercent, st.LastUsedBytes, st.LastLimitBytes, st.WarnCount, st.LastAdminThresholdPct)
	}
}

func runQuotaWarningSweepCLI(c *cmdContext) {
	baseURL := ""
	if dCfg, found, dErr := c.dir.GetDigestSettings(); dErr == nil && found {
		baseURL = dCfg.BaseURL
	}
	runner := &mta.QuotaWarningRunner{
		Dir: c.dir, Hostname: c.cfg.Hostname, BaseURL: baseURL, Now: time.Now,
		AdminDeliver: func(to string, raw []byte, when time.Time) error {
			from := "postmaster@" + c.cfg.Hostname
			_, dErr := mta.DeliverDirect(c.dir, from, []string{to}, raw, when)
			return dErr
		},
	}
	stats := runner.RunWithStats()
	if qStats, gErr := c.dir.GetQuotaWarningStats(); gErr == nil {
		outf("checked=%d warned=%d cleared=%d admin_notified=%d active_warned=%d active_critical=%d\n",
			stats.Checked, stats.Warned, stats.Cleared, stats.AdminNotified, qStats.WarnedCount, qStats.CriticalCount)
		return
	}
	outf("checked=%d warned=%d cleared=%d admin_notified=%d\n", stats.Checked, stats.Warned, stats.Cleared, stats.AdminNotified)
}

func runResetQuotaWarningState(c *cmdContext) {
	email := strings.ToLower(strings.TrimSpace(c.args[1]))
	if err := c.dir.ClearQuotaWarningState(email); err != nil {
		log.Fatalf("hermex-admin: reset-quota-warning-state: %v", err)
	}
	outf("reset quota warning state for %s\n", email)
}
