package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"strconv"
	"strings"
	"time"

	"hermex/internal/directory"
)

var domainOnboardingCommands = []command{
	{
		name:    "onboarding-settings",
		note:    "show global self-service domain onboarding and DNS TXT verification settings",
		minArgs: 0, maxArgs: 0,
		run: runShowOnboardingSettings,
	},
	{
		name:    "set-onboarding-settings",
		args:    "[options]...",
		note:    "update onboarding settings: --enabled, --public-signup, --interval-min, --token-ttl-hours, --auto-dkim, --auto-dns-sync, --auto-acme, --dns-sync-mode",
		minArgs: 1, maxArgs: 0,
		run: runSetOnboardingSettings,
	},
	{
		name:    "list-domain-onboarding",
		args:    "[--status=S] [--org-id=N] [--limit=N]",
		note:    "list domain onboarding DNS TXT verification requests",
		minArgs: 1, maxArgs: 4,
		run: runListDomainOnboarding,
	},
	{
		name:    "show-domain-onboarding",
		args:    "<id>",
		note:    "show one domain onboarding request and provisioning step statuses",
		minArgs: 2, maxArgs: 2,
		run: runShowDomainOnboarding,
	},
	{
		name:    "create-domain-onboarding",
		args:    "<domain> [options]...",
		note:    "create a pending domain onboarding claim: --org-id=N, --create-org, --org-name=NAME, --org-desc=DESC, --admin-local=USER, --admin-password=PASS, --dns-provider-id=N",
		minArgs: 2, maxArgs: 0,
		run: runCreateDomainOnboarding,
	},
	{
		name:    "verify-domain-onboarding",
		args:    "<id>",
		note:    "verify DNS TXT ownership for a pending onboarding claim and activate on match",
		minArgs: 2, maxArgs: 2,
		run: runVerifyDomainOnboarding,
	},
	{
		name:    "retry-domain-onboarding",
		args:    "<id>",
		note:    "retry failed activation or incomplete DKIM, DNS Sync, and ACME steps",
		minArgs: 2, maxArgs: 2,
		run: runRetryDomainOnboarding,
	},
	{
		name:    "cancel-domain-onboarding",
		args:    "<id>",
		note:    "cancel a pending domain onboarding claim",
		minArgs: 2, maxArgs: 2,
		run: runCancelDomainOnboarding,
	},
	{
		name:    "run-domain-onboarding-sweep",
		note:    "expire stale onboarding claims and poll due DNS TXT verifications",
		minArgs: 0, maxArgs: 0,
		run: runDomainOnboardingSweepCLI,
	},
}

func init() {
	commands = append(commands, domainOnboardingCommands...)
}

func writeOnboardingJSON(cmd string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("hermex-admin: %s: encode json: %v", cmd, err)
	}
	outln(string(raw))
}

func parsePositiveOnboardingID(cmd, raw string) int64 {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: %s: invalid id %q", cmd, raw)
	}
	return id
}

func runShowOnboardingSettings(c *cmdContext) {
	st, _, err := c.dir.GetDomainOnboardingSettings()
	if err != nil {
		log.Fatalf("hermex-admin: onboarding-settings: %v", err)
	}
	writeOnboardingJSON("onboarding-settings", st)
}

func runSetOnboardingSettings(c *cmdContext) {
	cur, _, err := c.dir.GetDomainOnboardingSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-onboarding-settings: %v", err)
	}
	if len(c.args) == 1 {
		writeOnboardingJSON("onboarding-settings", cur)
		return
	}
	next, err := parseOnboardingSettingsFlags(c.args[1:], cur)
	if err != nil {
		log.Fatalf("hermex-admin: set-onboarding-settings: %v", err)
	}
	if err := c.dir.SetDomainOnboardingSettings(next); err != nil {
		log.Fatalf("hermex-admin: set-onboarding-settings: %v", err)
	}
	updated, _, gErr := c.dir.GetDomainOnboardingSettings()
	if gErr != nil {
		log.Fatalf("hermex-admin: set-onboarding-settings: read back: %v", gErr)
	}
	writeOnboardingJSON("set-onboarding-settings", updated)
}

type onboardingSettingsFlagVals struct {
	enabled      bool
	publicSignup bool
	intervalMin  int
	tokenTTL     int
	autoDKIM     bool
	autoDNSSync  bool
	autoACME     bool
	syncMode     string
}

func parseOnboardingSettingsFlags(args []string, cur directory.DomainOnboardingSettings) (directory.DomainOnboardingSettings, error) {
	fs := flag.NewFlagSet("set-onboarding-settings", flag.ContinueOnError)
	vals := onboardingSettingsFlagVals{
		enabled:      cur.Enabled,
		publicSignup: cur.PublicSignupEnabled,
		intervalMin:  cur.CheckIntervalMinutes,
		tokenTTL:     cur.TokenTTLHours,
		autoDKIM:     cur.AutoDKIM,
		autoDNSSync:  cur.AutoDNSSync,
		autoACME:     cur.AutoACME,
		syncMode:     cur.DefaultDNSSyncMode,
	}
	fs.BoolVar(&vals.enabled, "enabled", cur.Enabled, "enable background verification worker")
	fs.BoolVar(&vals.publicSignup, "public-signup", cur.PublicSignupEnabled, "enable public signup")
	fs.IntVar(&vals.intervalMin, "interval-min", cur.CheckIntervalMinutes, "check interval in minutes")
	fs.IntVar(&vals.tokenTTL, "token-ttl-hours", cur.TokenTTLHours, "token TTL in hours")
	fs.BoolVar(&vals.autoDKIM, "auto-dkim", cur.AutoDKIM, "auto-generate DKIM key")
	fs.BoolVar(&vals.autoDNSSync, "auto-dns-sync", cur.AutoDNSSync, "auto-configure Managed DNS Sync")
	fs.BoolVar(&vals.autoACME, "auto-acme", cur.AutoACME, "auto-trigger ACME reconcile")
	fs.StringVar(&vals.syncMode, "dns-sync-mode", cur.DefaultDNSSyncMode, "auto_repair or detect_only")
	if err := fs.Parse(args); err != nil {
		return cur, err
	}
	applyOnboardingSettingsFlags(fs, &cur, vals)
	return cur, nil
}

func applyOnboardingSettingsFlags(fs *flag.FlagSet, cur *directory.DomainOnboardingSettings, vals onboardingSettingsFlagVals) {
	fs.Visit(func(f *flag.Flag) {
		applyOneOnboardingSettingFlag(f.Name, cur, vals)
	})
}

func applyOneOnboardingSettingFlag(name string, cur *directory.DomainOnboardingSettings, vals onboardingSettingsFlagVals) {
	switch name {
	case "enabled":
		cur.Enabled = vals.enabled
	case "public-signup":
		cur.PublicSignupEnabled = vals.publicSignup
	case "interval-min":
		cur.CheckIntervalMinutes = vals.intervalMin
	case "token-ttl-hours":
		cur.TokenTTLHours = vals.tokenTTL
	case "auto-dkim":
		cur.AutoDKIM = vals.autoDKIM
	case "auto-dns-sync":
		cur.AutoDNSSync = vals.autoDNSSync
	case "auto-acme":
		cur.AutoACME = vals.autoACME
	case "dns-sync-mode":
		cur.DefaultDNSSyncMode = strings.TrimSpace(vals.syncMode)
	}
}

func runListDomainOnboarding(c *cmdContext) {
	fs := flag.NewFlagSet("list-domain-onboarding", flag.ContinueOnError)
	status := fs.String("status", "", "filter by status")
	orgID := fs.Int64("org-id", 0, "filter by org id")
	limit := fs.Int("limit", 100, "max rows")
	if err := fs.Parse(c.args[1:]); err != nil {
		log.Fatalf("hermex-admin: list-domain-onboarding: %v", err)
	}
	rows, err := c.dir.ListDomainOnboardingRequests(directory.DomainOnboardingFilter{
		Status: strings.TrimSpace(*status),
		OrgID:  *orgID,
		Limit:  *limit,
	})
	if err != nil {
		log.Fatalf("hermex-admin: list-domain-onboarding: %v", err)
	}
	if rows == nil {
		rows = []directory.DomainOnboardingRequest{}
	}
	writeOnboardingJSON("list-domain-onboarding", rows)
}

func runShowDomainOnboarding(c *cmdContext) {
	id := parsePositiveOnboardingID("show-domain-onboarding", c.args[1])
	req, found, err := c.dir.GetDomainOnboardingRequest(id)
	if err != nil {
		log.Fatalf("hermex-admin: show-domain-onboarding: %v", err)
	}
	if !found {
		log.Fatalf("hermex-admin: show-domain-onboarding: request %d not found", id)
	}
	writeOnboardingJSON("show-domain-onboarding", req)
}

func runCreateDomainOnboarding(c *cmdContext) {
	in, err := parseCreateOnboardingFlags(c.args[1], c.args[2:])
	if err != nil {
		log.Fatalf("hermex-admin: create-domain-onboarding: %v", err)
	}
	req, statusTok, err := c.dir.CreateDomainOnboardingRequest(in)
	if err != nil {
		log.Fatalf("hermex-admin: create-domain-onboarding: %v", err)
	}
	writeOnboardingJSON("create-domain-onboarding", map[string]any{"request": req, "status_token": statusTok})
}

func parseCreateOnboardingFlags(domainName string, args []string) (directory.DomainOnboardingCreateInput, error) {
	fs := flag.NewFlagSet("create-domain-onboarding", flag.ContinueOnError)
	orgID := fs.Int64("org-id", 0, "existing org id")
	createOrg := fs.Bool("create-org", false, "create a new org on verification")
	orgName := fs.String("org-name", "", "new org name")
	orgDesc := fs.String("org-desc", "", "new org description")
	adminLocal := fs.String("admin-local", "", "initial admin local part")
	adminPass := fs.String("admin-password", "", "initial admin password")
	dnsProvID := fs.Int64("dns-provider-id", 0, "explicit DNS provider id")
	if err := fs.Parse(args); err != nil {
		return directory.DomainOnboardingCreateInput{}, err
	}
	in := directory.DomainOnboardingCreateInput{
		DomainName:     domainName,
		OrgID:          *orgID,
		CreateOrg:      *createOrg,
		OrgName:        *orgName,
		OrgDescription: *orgDesc,
		AdminLocalPart: *adminLocal,
		AdminPassword:  *adminPass,
		RequestedBy:    "cli",
	}
	if *dnsProvID > 0 {
		v := *dnsProvID
		in.DNSProviderID = &v
	}
	return in, nil
}

func runVerifyDomainOnboarding(c *cmdContext) {
	id := parsePositiveOnboardingID("verify-domain-onboarding", c.args[1])
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	updated, verified, err := srv.VerifyDomainOnboardingRequest(ctx, id, "cli")
	writeOnboardingJSON("verify-domain-onboarding", map[string]any{"verified": verified, "request": updated})
	if err != nil {
		log.Fatalf("hermex-admin: verify-domain-onboarding: %v", err)
	}
}

func runRetryDomainOnboarding(c *cmdContext) {
	id := parsePositiveOnboardingID("retry-domain-onboarding", c.args[1])
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	updated, err := srv.RetryDomainOnboardingRequest(ctx, id, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: retry-domain-onboarding: %v", err)
	}
	writeOnboardingJSON("retry-domain-onboarding", updated)
}

func runCancelDomainOnboarding(c *cmdContext) {
	id := parsePositiveOnboardingID("cancel-domain-onboarding", c.args[1])
	cancelled, err := c.dir.CancelDomainOnboardingRequest(id)
	if err != nil {
		log.Fatalf("hermex-admin: cancel-domain-onboarding: %v", err)
	}
	if !cancelled {
		log.Fatalf("hermex-admin: cancel-domain-onboarding: request %d not found", id)
	}
	writeOnboardingJSON("cancel-domain-onboarding", map[string]any{"id": id, "status": directory.OnboardingStatusCancelled})
}

func runDomainOnboardingSweepCLI(c *cmdContext) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	srv := newDNSSyncAdminServer(c)
	results, expired, err := srv.RunDomainOnboardingSweep(ctx, false, "cli")
	if err != nil {
		log.Fatalf("hermex-admin: run-domain-onboarding-sweep: %v", err)
	}
	writeOnboardingJSON("run-domain-onboarding-sweep", map[string]any{"expired": expired, "results": results})
}
