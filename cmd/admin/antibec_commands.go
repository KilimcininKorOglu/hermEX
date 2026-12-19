package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/mta"
)

var antibecCommands = []command{
	{
		name:    "antibec-policy",
		args:    "[--scope=global|org|domain] [--scope-id=N] [--effective] [--json]",
		note:    "show explicit or effective Anti-BEC policy for a scope",
		minArgs: 1,
		maxArgs: 5,
		run:     runShowAntiBECPolicy,
	},
	{
		name:    "set-antibec-policy",
		args:    "[options]...",
		note:    "update Anti-BEC policy (--scope=global|org|domain, --scope-id=N, --external-tag=BOOL, --external-banner=BOOL, --bec-enabled=BOOL, --auto-directory=BOOL, --protect-own-domains=BOOL, --subject-prefix=TEXT, --vip-action=A, --lookalike-action=A, --max-distance=1|2, --allowlist=A,B, --protected-domains=A,B, --banner-text=TEXT, --banner-html=HTML)",
		minArgs: 1,
		maxArgs: 0,
		run:     runSetAntiBECPolicy,
	},
	{
		name:    "delete-antibec-policy",
		args:    "--scope=org|domain --scope-id=N",
		note:    "delete a domain or organization Anti-BEC policy override",
		minArgs: 3,
		maxArgs: 3,
		run:     runDeleteAntiBECPolicy,
	},
	{
		name:    "list-antibec-vips",
		args:    "[--scope=global|org|domain] [--scope-id=N] [--json]",
		note:    "list protected VIP display-name entries",
		minArgs: 1,
		maxArgs: 4,
		run:     runListAntiBECVIPs,
	},
	{
		name:    "add-antibec-vip",
		args:    "--name=NAME [--scope=global|org|domain] [--scope-id=N] [--email=ADDR] [--aliases=A,B]",
		note:    "add a protected VIP display-name entry",
		minArgs: 2,
		maxArgs: 6,
		run:     runAddAntiBECVIP,
	},
	{
		name:    "delete-antibec-vip",
		args:    "<id>",
		note:    "delete a protected VIP display-name entry by ID",
		minArgs: 2,
		maxArgs: 2,
		run:     runDeleteAntiBECVIP,
	},
	{
		name:    "list-antibec-events",
		args:    "[--match-type=T] [--action=A] [--limit=N] [--offset=N] [--json]",
		note:    "list recorded Anti-BEC detection events",
		minArgs: 1,
		maxArgs: 6,
		run:     runListAntiBECEvents,
	},
	{
		name:    "test-antibec",
		args:    "--from=HDR [--domain-id=N] [--envelope-from=ADDR] [--reply-to=HDR] [--subject=TEXT] [--json]",
		note:    "simulate Anti-BEC evaluation for sample sender headers",
		minArgs: 2,
		maxArgs: 7,
		run:     runTestAntiBEC,
	},
}

func init() {
	commands = append(commands, antibecCommands...)
}

type antiBECScopeOpts struct {
	scopeType string
	scopeID   int64
	effective bool
	asJSON    bool
}

func parseAntiBECScopeArgs(args []string) (antiBECScopeOpts, error) {
	opts := antiBECScopeOpts{scopeType: directory.AntiBECScopeGlobal}
	for i := range args {
		a := args[i]
		switch {
		case a == "--effective":
			opts.effective = true
		case a == "--json":
			opts.asJSON = true
		case strings.HasPrefix(a, "--scope="):
			opts.scopeType = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--scope=")))
		case strings.HasPrefix(a, "--scope-id="):
			n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(a, "--scope-id=")), 10, 64)
			if err != nil {
				return opts, fmt.Errorf("invalid --scope-id")
			}
			opts.scopeID = n
		default:
			return opts, fmt.Errorf("unknown option %q", a)
		}
	}
	if !directory.ValidAntiBECScope(opts.scopeType, opts.scopeID) {
		return opts, fmt.Errorf("invalid scope %q/%d", opts.scopeType, opts.scopeID)
	}
	return opts, nil
}

func parseSetAntiBECPolicyArgs(args []string, base directory.AntiBECPolicy) (directory.AntiBECPolicy, error) {
	pol := base
	for i := range args {
		if err := applyAntiBECPolicyFlag(&pol, args[i]); err != nil {
			return pol, err
		}
	}
	return directory.NormalizeAndValidateAntiBECPolicy(pol)
}

func applyAntiBECPolicyFlag(pol *directory.AntiBECPolicy, arg string) error {
	if handled, err := applyAntiBECBoolFlag(pol, arg); handled {
		return err
	}
	if handled, err := applyAntiBECScopeOrIntFlag(pol, arg); handled {
		return err
	}
	return applyAntiBECStringFlag(pol, arg)
}

func applyAntiBECBoolFlag(pol *directory.AntiBECPolicy, arg string) (bool, error) {
	pairs := []struct {
		prefix string
		target *bool
	}{
		{"--external-tag=", &pol.ExternalTagEnabled},
		{"--external-banner=", &pol.ExternalBannerEnabled},
		{"--bec-enabled=", &pol.BECEnabled},
		{"--auto-directory=", &pol.AutoProtectDirectory},
		{"--protect-own-domains=", &pol.ProtectOwnDomains},
	}
	for i := range pairs {
		if v, ok := strings.CutPrefix(arg, pairs[i].prefix); ok {
			b, err := parseSCIMTokenStatus(v)
			if err != nil {
				return true, fmt.Errorf("%s expects true or false", pairs[i].prefix)
			}
			*pairs[i].target = b
			return true, nil
		}
	}
	return false, nil
}

func applyAntiBECScopeOrIntFlag(pol *directory.AntiBECPolicy, arg string) (bool, error) {
	if v, ok := strings.CutPrefix(arg, "--scope="); ok {
		pol.ScopeType = strings.ToLower(strings.TrimSpace(v))
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--scope-id="); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return true, fmt.Errorf("invalid --scope-id")
		}
		pol.ScopeID = n
		return true, nil
	}
	if v, ok := strings.CutPrefix(arg, "--max-distance="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return true, fmt.Errorf("invalid --max-distance")
		}
		pol.LookalikeMaxDistance = n
		return true, nil
	}
	return false, nil
}

func applyAntiBECStringFlag(pol *directory.AntiBECPolicy, arg string) error {
	switch {
	case strings.HasPrefix(arg, "--subject-prefix="):
		pol.ExternalSubjectPrefix = strings.TrimPrefix(arg, "--subject-prefix=")
	case strings.HasPrefix(arg, "--vip-action="):
		pol.VIPAction = strings.TrimPrefix(arg, "--vip-action=")
	case strings.HasPrefix(arg, "--lookalike-action="):
		pol.LookalikeAction = strings.TrimPrefix(arg, "--lookalike-action=")
	case strings.HasPrefix(arg, "--banner-text="):
		pol.ExternalBannerText = strings.TrimPrefix(arg, "--banner-text=")
	case strings.HasPrefix(arg, "--banner-html="):
		pol.ExternalBannerHTML = strings.TrimPrefix(arg, "--banner-html=")
	case strings.HasPrefix(arg, "--allowlist="):
		pol.Allowlist = splitCSVFlags(strings.TrimPrefix(arg, "--allowlist="))
	case strings.HasPrefix(arg, "--protected-domains="):
		pol.ProtectedDomains = splitCSVFlags(strings.TrimPrefix(arg, "--protected-domains="))
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func splitCSVFlags(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for i := range parts {
		if v := strings.TrimSpace(parts[i]); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseAddAntiBECVIPArgs(args []string) (directory.AntiBECVIP, error) {
	v := directory.AntiBECVIP{ScopeType: directory.AntiBECScopeGlobal, CreatedBy: "cli"}
	for i := range args {
		a := args[i]
		switch {
		case strings.HasPrefix(a, "--name="):
			v.DisplayName = strings.TrimSpace(strings.TrimPrefix(a, "--name="))
		case strings.HasPrefix(a, "--scope="):
			v.ScopeType = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--scope=")))
		case strings.HasPrefix(a, "--scope-id="):
			n, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(a, "--scope-id=")), 10, 64)
			if err != nil {
				return v, fmt.Errorf("invalid --scope-id")
			}
			v.ScopeID = n
		case strings.HasPrefix(a, "--email="):
			v.Email = strings.TrimSpace(strings.TrimPrefix(a, "--email="))
		case strings.HasPrefix(a, "--aliases="):
			v.Aliases = splitCSVFlags(strings.TrimPrefix(a, "--aliases="))
		default:
			return v, fmt.Errorf("unknown option %q", a)
		}
	}
	if !directory.ValidAntiBECScope(v.ScopeType, v.ScopeID) || v.DisplayName == "" {
		return v, fmt.Errorf("valid scope and --name are required")
	}
	return v, nil
}

type antiBECEventsOpts struct {
	filter directory.AntiBECEventFilter
	asJSON bool
}

func parseAntiBECEventsArgs(args []string) (antiBECEventsOpts, error) {
	opts := antiBECEventsOpts{filter: directory.AntiBECEventFilter{AllScopes: true, Limit: 50}}
	for i := range args {
		if err := applyAntiBECEventFlag(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	return opts, nil
}

func applyAntiBECEventFlag(opts *antiBECEventsOpts, a string) error {
	if a == "--json" {
		opts.asJSON = true
		return nil
	}
	if v, ok := strings.CutPrefix(a, "--match-type="); ok {
		opts.filter.MatchType = strings.TrimSpace(v)
		return nil
	}
	if v, ok := strings.CutPrefix(a, "--action="); ok {
		opts.filter.Action = strings.TrimSpace(v)
		return nil
	}
	return applyAntiBECEventIntFlag(opts, a)
}

func applyAntiBECEventIntFlag(opts *antiBECEventsOpts, a string) error {
	if v, ok := strings.CutPrefix(a, "--limit="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 || n > 500 {
			return fmt.Errorf("--limit must be 1..500")
		}
		opts.filter.Limit = n
		return nil
	}
	if v, ok := strings.CutPrefix(a, "--offset="); ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return fmt.Errorf("--offset must be >= 0")
		}
		opts.filter.Offset = n
		return nil
	}
	return fmt.Errorf("unknown option %q", a)
}

type antiBECTestCLIOpts struct {
	domainID int64
	envFrom  string
	fromHdr  string
	replyTo  string
	subject  string
	asJSON   bool
}

func parseTestAntiBECArgs(args []string) (antiBECTestCLIOpts, error) {
	var opts antiBECTestCLIOpts
	for i := range args {
		if err := applyTestAntiBECFlag(&opts, args[i]); err != nil {
			return opts, err
		}
	}
	if opts.fromHdr == "" && opts.envFrom == "" {
		return opts, fmt.Errorf("--from or --envelope-from is required")
	}
	return opts, nil
}

func applyTestAntiBECFlag(opts *antiBECTestCLIOpts, a string) error {
	if a == "--json" {
		opts.asJSON = true
		return nil
	}
	if v, ok := strings.CutPrefix(a, "--domain-id="); ok {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid --domain-id")
		}
		opts.domainID = n
		return nil
	}
	return applyTestAntiBECStringFlag(opts, a)
}

func applyTestAntiBECStringFlag(opts *antiBECTestCLIOpts, a string) error {
	switch {
	case strings.HasPrefix(a, "--envelope-from="):
		opts.envFrom = strings.TrimSpace(strings.TrimPrefix(a, "--envelope-from="))
	case strings.HasPrefix(a, "--from="):
		opts.fromHdr = strings.TrimSpace(strings.TrimPrefix(a, "--from="))
	case strings.HasPrefix(a, "--reply-to="):
		opts.replyTo = strings.TrimSpace(strings.TrimPrefix(a, "--reply-to="))
	case strings.HasPrefix(a, "--subject="):
		opts.subject = strings.TrimSpace(strings.TrimPrefix(a, "--subject="))
	default:
		return fmt.Errorf("unknown option %q", a)
	}
	return nil
}

func runShowAntiBECPolicy(c *cmdContext) {
	opts, err := parseAntiBECScopeArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: antibec-policy: %v", err)
	}
	pol, explicit, qErr := loadCLIAntiBECPolicy(c, opts)
	if qErr != nil {
		log.Fatalf("hermex-admin: antibec-policy: %v", qErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(map[string]any{"policy": pol, "explicit": explicit}); jErr != nil {
			log.Fatalf("hermex-admin: antibec-policy: %v", jErr)
		}
		return
	}
	outf("scope=%s:%d explicit=%t external_tag=%t external_banner=%t bec_enabled=%t vip_action=%s lookalike_action=%s max_distance=%d prefix=%q\n",
		pol.ScopeType, pol.ScopeID, explicit, pol.ExternalTagEnabled, pol.ExternalBannerEnabled,
		pol.BECEnabled, pol.VIPAction, pol.LookalikeAction, pol.LookalikeMaxDistance, pol.ExternalSubjectPrefix)
}

func loadCLIAntiBECPolicy(c *cmdContext, opts antiBECScopeOpts) (directory.AntiBECPolicy, bool, error) {
	if !opts.effective {
		pol, explicit, err := c.dir.GetAntiBECPolicy(opts.scopeType, opts.scopeID)
		if !explicit && opts.scopeType == directory.AntiBECScopeGlobal && err == nil {
			return directory.DefaultAntiBECPolicy(), false, nil
		}
		return pol, explicit, err
	}
	domID, orgID := resolveCLIScopeIDs(c, opts.scopeType, opts.scopeID)
	pol, err := c.dir.EffectiveAntiBECPolicy(domID, orgID)
	return pol, true, err
}

func resolveCLIScopeIDs(c *cmdContext, scopeType string, scopeID int64) (domID, orgID int64) {
	switch scopeType {
	case directory.AntiBECScopeDomain:
		domID = scopeID
		if d, found, dErr := c.dir.GetDomain(domID); dErr == nil && found {
			orgID = d.OrgID
		}
	case directory.AntiBECScopeOrg:
		orgID = scopeID
	}
	return domID, orgID
}

func runSetAntiBECPolicy(c *cmdContext) {
	pre, err := parseAntiBECScopeOnly(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-antibec-policy: %v", err)
	}
	base, found, bErr := c.dir.GetAntiBECPolicy(pre.scopeType, pre.scopeID)
	if bErr != nil {
		log.Fatalf("hermex-admin: set-antibec-policy: %v", bErr)
	}
	if !found {
		base = directory.DefaultAntiBECPolicy()
		base.ScopeType = pre.scopeType
		base.ScopeID = pre.scopeID
	}
	pol, pErr := parseSetAntiBECPolicyArgs(c.args[1:], base)
	if pErr != nil {
		log.Fatalf("hermex-admin: set-antibec-policy: %v", pErr)
	}
	saved, sErr := c.dir.SetAntiBECPolicy(pol)
	if sErr != nil {
		log.Fatalf("hermex-admin: set-antibec-policy: %v", sErr)
	}
	outf("saved antibec policy %s:%d vip_action=%s lookalike_action=%s\n", saved.ScopeType, saved.ScopeID, saved.VIPAction, saved.LookalikeAction)
}

func parseAntiBECScopeOnly(args []string) (antiBECScopeOpts, error) {
	opts := antiBECScopeOpts{scopeType: directory.AntiBECScopeGlobal}
	for i := range args {
		a := args[i]
		if v, ok := strings.CutPrefix(a, "--scope="); ok {
			opts.scopeType = strings.ToLower(strings.TrimSpace(v))
		} else if v, ok := strings.CutPrefix(a, "--scope-id="); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				return opts, fmt.Errorf("invalid --scope-id")
			}
			opts.scopeID = n
		}
	}
	if !directory.ValidAntiBECScope(opts.scopeType, opts.scopeID) {
		return opts, fmt.Errorf("invalid scope %q/%d", opts.scopeType, opts.scopeID)
	}
	return opts, nil
}

func runDeleteAntiBECPolicy(c *cmdContext) {
	opts, err := parseAntiBECScopeArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: delete-antibec-policy: %v", err)
	}
	deleted, dErr := c.dir.DeleteAntiBECPolicy(opts.scopeType, opts.scopeID)
	if dErr != nil {
		log.Fatalf("hermex-admin: delete-antibec-policy: %v", dErr)
	}
	outf("deleted=%t scope=%s:%d\n", deleted, opts.scopeType, opts.scopeID)
}

func runListAntiBECVIPs(c *cmdContext) {
	opts, err := parseAntiBECScopeArgs(c.args[1:])
	if err != nil && len(c.args) > 1 {
		log.Fatalf("hermex-admin: list-antibec-vips: %v", err)
	}
	st := ""
	sid := int64(0)
	if hasArgPrefix(c.args[1:], "--scope=") {
		st = opts.scopeType
		sid = opts.scopeID
	}
	list, lErr := c.dir.ListAntiBECVIPs(st, sid)
	if lErr != nil {
		log.Fatalf("hermex-admin: list-antibec-vips: %v", lErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(list); jErr != nil {
			log.Fatalf("hermex-admin: list-antibec-vips: %v", jErr)
		}
		return
	}
	for i := range list {
		v := list[i]
		outf("#%d scope=%s:%d name=%q email=%s aliases=%s\n", v.ID, v.ScopeType, v.ScopeID, v.DisplayName, v.Email, strings.Join(v.Aliases, ","))
	}
}

func hasArgPrefix(args []string, prefix string) bool {
	for i := range args {
		if strings.HasPrefix(args[i], prefix) {
			return true
		}
	}
	return false
}

func runAddAntiBECVIP(c *cmdContext) {
	v, err := parseAddAntiBECVIPArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: add-antibec-vip: %v", err)
	}
	id, cErr := c.dir.CreateAntiBECVIP(v)
	if cErr != nil {
		log.Fatalf("hermex-admin: add-antibec-vip: %v", cErr)
	}
	outf("created antibec vip #%d (%s)\n", id, v.DisplayName)
}

func runDeleteAntiBECVIP(c *cmdContext) {
	id := mustParsePositiveID("delete-antibec-vip", c.args[1])
	deleted, err := c.dir.DeleteAntiBECVIP(id)
	if err != nil {
		log.Fatalf("hermex-admin: delete-antibec-vip: %v", err)
	}
	outf("deleted=%t id=%d\n", deleted, id)
}

func runListAntiBECEvents(c *cmdContext) {
	opts, err := parseAntiBECEventsArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: list-antibec-events: %v", err)
	}
	list, lErr := c.dir.ListAntiBECEvents(opts.filter)
	if lErr != nil {
		log.Fatalf("hermex-admin: list-antibec-events: %v", lErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(list); jErr != nil {
			log.Fatalf("hermex-admin: list-antibec-events: %v", jErr)
		}
		return
	}
	for i := range list {
		ev := list[i]
		outf("#%d dom=%d rcpt=%s sender=%s type=%s action=%s reason=%q\n",
			ev.ID, ev.DomainID, ev.Recipient, ev.SenderEmail, ev.MatchType, ev.ActionTaken, ev.Reason)
	}
}

func runTestAntiBEC(c *cmdContext) {
	opts, err := parseTestAntiBECArgs(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: test-antibec: %v", err)
	}
	orgID := int64(0)
	if opts.domainID > 0 {
		if d, found, dErr := c.dir.GetDomain(opts.domainID); dErr == nil && found {
			orgID = d.OrgID
		}
	}
	raw := fmt.Sprintf("From: %s\r\nReply-To: %s\r\nSubject: %s\r\n\r\nCLI test\r\n", opts.fromHdr, opts.replyTo, opts.subject)
	res, pol, eErr := mta.EvaluateAntiBECForDomain(c.dir, opts.domainID, orgID, opts.envFrom, []byte(raw))
	if eErr != nil {
		log.Fatalf("hermex-admin: test-antibec: %v", eErr)
	}
	if opts.asJSON {
		if jErr := writeTraceJSON(map[string]any{"result": res, "policy": pol}); jErr != nil {
			log.Fatalf("hermex-admin: test-antibec: %v", jErr)
		}
		return
	}
	outf("policy=%s:%d external=%t allowlisted=%t bec=%t match_type=%s target=%q action=%s reason=%q\n",
		pol.ScopeType, pol.ScopeID, res.IsExternal, res.Allowlisted, res.BECMatched, res.MatchType, res.MatchedTarget, res.Action, res.Reason)
}
