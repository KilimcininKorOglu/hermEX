package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

var securityCommands = []command{
	{
		name:    "show-antispam",
		note:    "show antispam weights, thresholds, and greylist settings",
		minArgs: 0, maxArgs: 0,
		run: runShowAntispam,
	},
	{
		name:    "set-antispam",
		args:    "[options]...",
		note:    "configure antispam scores: --kill-score, --spf-fail, --bayes-weight, etc.",
		minArgs: 1, maxArgs: 0,
		run: runSetAntispam,
	},
	{
		name:    "retrain-bayes",
		note:    "retrain Bayesian spam model from user mailboxes",
		minArgs: 0, maxArgs: 0,
		run: runRetrainBayes,
	},
	{
		name:    "set-greylist",
		args:    "<on|off> [options]...",
		note:    "configure greylisting: --delay=, --lifetime=, --confirmed-ttl=, --whitelist-days=",
		minArgs: 2, maxArgs: 0,
		run: runSetGreylist,
	},
	{
		name:    "set-message-size",
		args:    "[mb]",
		note:    "get or set maximum inbound message size in megabytes",
		minArgs: 1, maxArgs: 2,
		run: runSetMessageSize,
	},
	{
		name:    "set-inbound-rate",
		args:    "[options]...",
		note:    "get or set inbound SMTP per-IP rate limits: --enable, --disable, --burst=N, --window=N",
		minArgs: 1, maxArgs: 0,
		run: runSetInboundRate,
	},
	{
		name:    "set-outbound-rate",
		args:    "[options]...",
		note:    "get or set outbound recipient rate limits: --enable, --disable, --limit=N, --window=N",
		minArgs: 1, maxArgs: 0,
		run: runSetOutboundRate,
	},
	{
		name:    "set-global-gateway",
		args:    "[host:port|off] [options]...",
		note:    "get, set, or remove (--delete) global outbound SMTP gateway",
		minArgs: 1, maxArgs: 0,
		run: runSetGlobalGateway,
	},
	{
		name:    "list-sender-rules",
		note:    "list sender allowlist and blocklist rules",
		minArgs: 0, maxArgs: 0,
		run: runListSenderRules,
	},
	{
		name:    "add-sender-rule",
		args:    "<rule> <allow|block>",
		note:    "add sender allowlist or blocklist rule",
		minArgs: 3, maxArgs: 3,
		run: runAddSenderRule,
	},
	{
		name:    "delete-sender-rule",
		args:    "<pattern>",
		note:    "delete sender access rule by pattern",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSenderRule,
	},
	{
		name:    "list-av-quarantine",
		args:    "[--status=held|released] [--requests] [--limit=N]",
		note:    "list antivirus quarantined messages",
		minArgs: 1, maxArgs: 4,
		run: runListAVQuarantine,
	},
	{
		name:    "release-quarantine",
		args:    "<id> [--to=addr1,addr2] [--reason=TEXT]",
		note:    "release and deliver an antivirus quarantined message",
		minArgs: 2, maxArgs: 4,
		run: runReleaseQuarantine,
	},
	{
		name:    "spam-history",
		args:    "[--limit=N]",
		note:    "list recent antispam classification verdicts (default limit 200)",
		minArgs: 1, maxArgs: 2,
		run: runSpamHistory,
	},
}

func init() {
	commands = append(commands, securityCommands...)
}

func runShowAntispam(c *cmdContext) {
	st, found, err := c.dir.GetAntispamSettings()
	if err != nil {
		log.Fatalf("hermex-admin: show-antispam: %v", err)
	}
	if !found {
		outln("using default antispam settings (no overrides saved)")
	}
	outf("Threshold (Kill):    %d\n", st.Threshold)
	outf("SPF Fail Score:      %d (SoftFail: %d)\n", st.SPFFail, st.SPFSoftFail)
	outf("DKIM Fail Score:     %d\n", st.DKIMFail)
	outf("DMARC Fail Score:    %d (Reject at SMTP: %t)\n", st.DMARCFail, st.DMARCSMTPReject)
	outf("DNSBL Hit Score:     %d (Zones: %q)\n", st.DNSBLHit, st.Zones)
	outf("URIBL Hit Score:     %d (Zones: %q)\n", st.URIBLHit, st.URIBLZones)
	outf("Spamhaus DQS Key:    %s\n", keyStateLabel(st.HasSpamhausDQSKey || st.SpamhausDQSKey != ""))
	outf("AbuseIPDB:           weight=%d min_score=%d key=%s\n", st.AbuseIPDBHit, st.AbuseIPDBMinScore, keyStateLabel(st.HasAbuseIPDBAPIKey || st.AbuseIPDBAPIKey != ""))
	outf("VirusTotal:          weight=%d min_malicious=%d key=%s\n", st.VirusTotalHit, st.VirusTotalMinMalicious, keyStateLabel(st.HasVirusTotalAPIKey || st.VirusTotalAPIKey != ""))
	outf("Bayes Weight:        %d (Probability: %.2f)\n", st.BayesSpam, st.BayesProb)
	outf("SpamAssassin Weight: %d (Threshold: %.2f)\n", st.SARulesHit, st.SAThreshold)
	glOn, glErr := c.dir.GetGreylistEnabled()
	if glErr == nil {
		outf("Greylisting Enabled: %t\n", glOn)
	}
}

func parseAntispamFlag(arg string, st *directory.AntispamSettings) error {
	matched, err := parseAntispamScoreFlag(arg, st)
	if err != nil {
		return err
	}
	if matched {
		return nil
	}
	return parseAntispamFeatureFlag(arg, st)
}

func parseAntispamScoreFlag(arg string, st *directory.AntispamSettings) (bool, error) {
	prefixes := []struct {
		prefix string
		target *int
	}{
		{"--kill-score=", &st.Threshold},
		{"--spf-fail=", &st.SPFFail},
		{"--spf-softfail=", &st.SPFSoftFail},
		{"--dkim-fail=", &st.DKIMFail},
		{"--dmarc-fail=", &st.DMARCFail},
		{"--dnsbl-hit=", &st.DNSBLHit},
		{"--uribl-hit=", &st.URIBLHit},
		{"--abuseipdb-hit=", &st.AbuseIPDBHit},
		{"--abuseipdb-min-score=", &st.AbuseIPDBMinScore},
		{"--virustotal-hit=", &st.VirusTotalHit},
		{"--virustotal-min-malicious=", &st.VirusTotalMinMalicious},
		{"--bayes-weight=", &st.BayesSpam},
		{"--sa-weight=", &st.SARulesHit},
	}
	for idx := range prefixes {
		p := prefixes[idx]
		if val, ok := strings.CutPrefix(arg, p.prefix); ok {
			n, err := strconv.Atoi(val)
			if err != nil {
				return true, err
			}
			if n < 0 {
				return true, fmt.Errorf("score weight cannot be negative: %q", arg)
			}
			*p.target = n
			return true, nil
		}
	}
	return false, nil
}

func parseAntispamFeatureFlag(arg string, st *directory.AntispamSettings) error {
	switch {
	case strings.HasPrefix(arg, "--bayes-prob="):
		f, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--bayes-prob="), 64)
		if err != nil {
			return err
		}
		st.BayesProb = f
	case strings.HasPrefix(arg, "--sa-threshold="):
		f, err := strconv.ParseFloat(strings.TrimPrefix(arg, "--sa-threshold="), 64)
		if err != nil {
			return err
		}
		st.SAThreshold = f
	case strings.HasPrefix(arg, "--zones="):
		st.Zones = strings.TrimPrefix(arg, "--zones=")
	case strings.HasPrefix(arg, "--uribl-zones="):
		st.URIBLZones = strings.TrimSpace(strings.TrimPrefix(arg, "--uribl-zones="))
	case strings.HasPrefix(arg, "--dmarc-smtp-reject="):
		b, err := parseOnOffFlag(strings.TrimPrefix(arg, "--dmarc-smtp-reject="))
		if err != nil {
			return err
		}
		st.DMARCSMTPReject = *b
	default:
		return parseAntispamKeyFlag(arg, st)
	}
	return nil
}

func parseAntispamKeyFlag(arg string, st *directory.AntispamSettings) error {
	switch {
	case strings.HasPrefix(arg, "--spamhaus-dqs-key="):
		st.SpamhausDQSKey = strings.TrimSpace(strings.TrimPrefix(arg, "--spamhaus-dqs-key="))
	case arg == "--clear-spamhaus-dqs-key":
		st.SpamhausDQSKey = ""
	case strings.HasPrefix(arg, "--abuseipdb-key="):
		st.AbuseIPDBAPIKey = strings.TrimSpace(strings.TrimPrefix(arg, "--abuseipdb-key="))
	case arg == "--clear-abuseipdb-key":
		st.AbuseIPDBAPIKey = ""
	case strings.HasPrefix(arg, "--virustotal-key="):
		st.VirusTotalAPIKey = strings.TrimSpace(strings.TrimPrefix(arg, "--virustotal-key="))
	case arg == "--clear-virustotal-key":
		st.VirusTotalAPIKey = ""
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func keyStateLabel(set bool) string {
	if set {
		return "set"
	}
	return "unset"
}

func defaultAntispamSettings() directory.AntispamSettings {
	return directory.AntispamSettings{
		Threshold:   antispam.DefaultThreshold,
		SPFFail:     antispam.DefaultWeights.SPFFail,
		SPFSoftFail: antispam.DefaultWeights.SPFSoftFail,
		DKIMFail:    antispam.DefaultWeights.DKIMFail,
		DMARCFail:   antispam.DefaultWeights.DMARCFail,
		DNSBLHit:    antispam.DefaultWeights.DNSBLHit,
		URIBLHit:    antispam.DefaultWeights.URIBLHit,
		BayesSpam:   antispam.DefaultWeights.BayesSpam,
		BayesProb:   antispam.DefaultBayesProb,
		SARulesHit:  antispam.DefaultWeights.SARulesHit,
		SAThreshold: antispam.DefaultSAThreshold,
	}
}

func runSetAntispam(c *cmdContext) {
	if len(c.args) < 2 {
		log.Fatal("hermex-admin: set-antispam: at least one option is required")
	}
	st, hasSettings, err := c.dir.GetAntispamSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-antispam: read current: %v", err)
	}
	if !hasSettings {
		st = defaultAntispamSettings()
	}
	for idx := range c.args[1:] {
		if err := parseAntispamFlag(c.args[1:][idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-antispam: %v", err)
		}
	}
	st.UpdatedAt = time.Now().Unix()
	if err := c.dir.SetAntispamSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-antispam: %v", err)
	}
	outln("antispam settings updated")
}

func trainBayesFolder(st *objectstore.Store, m *antispam.BayesModel, fid int64, spam bool, limit int) int {
	msgs, err := st.ListMessages(fid)
	if err != nil {
		return 0
	}
	if len(msgs) > 500 {
		msgs = msgs[len(msgs)-500:]
	}
	count := 0
	for i := len(msgs) - 1; i >= 0 && count < limit; i-- {
		raw, err := st.GetMessageRaw(fid, msgs[i].UID)
		if err != nil {
			continue
		}
		m.Train(antispam.MessageText(raw), spam)
		count++
	}
	return count
}

func runRetrainBayes(c *cmdContext) {
	nbox, nspam, nham, err := c.maint().retrainBayes(context.Background())
	if err != nil {
		log.Fatalf("hermex-admin: retrain-bayes: %v", err)
	}
	outf("Bayesian filter retrained from %d mailboxes (%d spam, %d ham)\n", nbox, nspam, nham)
}

func parseGreylistFlags(args []string, t *directory.GreylistTimings) error {
	for idx := range args {
		if err := parseGreylistFlag(args[idx], t); err != nil {
			return err
		}
	}
	return nil
}

func parseGreylistFlag(arg string, t *directory.GreylistTimings) error {
	for _, spec := range []struct {
		prefix string
		target *int64
		mult   int64
	}{
		{"--delay=", &t.MinDelay, 1},
		{"--lifetime=", &t.UnconfirmedTTL, 1},
		{"--confirmed-ttl=", &t.ConfirmedTTL, 1},
		{"--whitelist-days=", &t.ConfirmedTTL, 86400},
	} {
		if val, ok := strings.CutPrefix(arg, spec.prefix); ok {
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil || n < 1 {
				return fmt.Errorf("invalid value %q for %s", val, strings.TrimSuffix(spec.prefix, "="))
			}
			*spec.target = n * spec.mult
			return nil
		}
	}
	return fmt.Errorf("unknown option %q", arg)
}

func runSetGreylist(c *cmdContext) {
	b, err := parseOnOffFlag(c.args[1])
	if err != nil {
		log.Fatalf("hermex-admin: set-greylist: %v", err)
	}
	on := *b
	if len(c.args) > 2 {
		timings, found, gErr := c.dir.GetGreylistTimings()
		if gErr != nil {
			log.Fatalf("hermex-admin: set-greylist: read timings: %v", gErr)
		}
		if !found {
			timings = directory.GreylistTimings{MinDelay: 300, UnconfirmedTTL: 86400, ConfirmedTTL: 30 * 86400}
		}
		if err := parseGreylistFlags(c.args[2:], &timings); err != nil {
			log.Fatalf("hermex-admin: set-greylist: %v", err)
		}
		if err := c.dir.SetGreylistTimings(timings); err != nil {
			log.Fatalf("hermex-admin: set-greylist timings: %v", err)
		}
	}
	if err := c.dir.SetGreylistEnabled(on); err != nil {
		log.Fatalf("hermex-admin: set-greylist: %v", err)
	}
	outf("greylisting set to %t\n", on)
}

func runSetMessageSize(c *cmdContext) {
	if len(c.args) == 1 {
		ms, found, err := c.dir.GetMessageSizeSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-message-size: %v", err)
		}
		if !found {
			ms.MaxInboundBytes = directory.DefaultMaxInboundBytes
		}
		outf("max inbound message size: %d bytes (configured=%t)\n", ms.MaxInboundBytes, found)
		return
	}
	mb, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || mb < 0 || mb > math.MaxInt64/(1024*1024) {
		log.Fatalf("hermex-admin: set-message-size: invalid megabytes %q", c.args[1])
	}
	bytes := mb * 1024 * 1024
	if err := c.dir.SetMessageSizeSettings(directory.MessageSizeSettings{MaxInboundBytes: bytes}); err != nil {
		log.Fatalf("hermex-admin: set-message-size: %v", err)
	}
	outf("maximum message size set to %d MB (%d bytes)\n", mb, bytes)
}

func runSetInboundRate(c *cmdContext) {
	st, found, err := c.dir.GetRateLimitSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-inbound-rate: %v", err)
	}
	if !found && st.Burst == 0 {
		st = directory.RateLimitSettings{Burst: 60, WindowSeconds: 60}
	}
	if len(c.args) == 1 {
		outf("inbound SMTP rate limit: enabled=%t burst=%d window=%ds\n", st.Enabled, st.Burst, st.WindowSeconds)
		return
	}
	for idx := range c.args[1:] {
		if err := parseInboundRateFlag(c.args[1+idx], &st); err != nil {
			log.Fatalf("hermex-admin: set-inbound-rate: %v", err)
		}
	}
	if err := c.dir.SetRateLimitSettings(st); err != nil {
		log.Fatalf("hermex-admin: set-inbound-rate: %v", err)
	}
	outf("inbound SMTP rate limit updated: enabled=%t burst=%d window=%ds\n", st.Enabled, st.Burst, st.WindowSeconds)
}

func parseInboundRateFlag(arg string, st *directory.RateLimitSettings) error {
	switch {
	case arg == "--enable":
		st.Enabled = true
	case arg == "--disable":
		st.Enabled = false
	case strings.HasPrefix(arg, "--burst="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--burst="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid burst %q", arg)
		}
		st.Burst = n
	case strings.HasPrefix(arg, "--window="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--window="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid window %q", arg)
		}
		st.WindowSeconds = n
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func parseOutboundRateFlags(args []string, s *directory.OutboundSettings) error {
	for idx := range args {
		if err := parseOutboundRateFlag(args[idx], s); err != nil {
			return err
		}
	}
	return nil
}

func parseOutboundRateFlag(arg string, s *directory.OutboundSettings) error {
	switch {
	case strings.HasPrefix(arg, "--limit="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--limit="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid limit %q", arg)
		}
		s.RecipientCap = n
	case strings.HasPrefix(arg, "--window="):
		n, err := strconv.Atoi(strings.TrimPrefix(arg, "--window="))
		if err != nil || n < 1 {
			return fmt.Errorf("invalid window %q", arg)
		}
		s.WindowSeconds = n
	case arg == "--enable":
		s.Enabled = true
	case arg == "--disable":
		s.Enabled = false
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func runSetOutboundRate(c *cmdContext) {
	curr, found, err := c.dir.GetOutboundSettings()
	if err != nil {
		log.Fatalf("hermex-admin: set-outbound-rate: %v", err)
	}
	if !found {
		curr = directory.OutboundSettings{Enabled: false, RecipientCap: 500, WindowSeconds: 3600}
	}
	if len(c.args) == 1 {
		outf("outbound rate limit: enabled=%t cap=%d window=%ds (configured=%t)\n", curr.Enabled, curr.RecipientCap, curr.WindowSeconds, found)
		return
	}
	if err := parseOutboundRateFlags(c.args[1:], &curr); err != nil {
		log.Fatalf("hermex-admin: set-outbound-rate: %v", err)
	}
	if err := c.dir.SetOutboundSettings(curr); err != nil {
		log.Fatalf("hermex-admin: set-outbound-rate: %v", err)
	}
	outf("outbound rate limit set to %d recipients per %d seconds (enabled: %t)\n", curr.RecipientCap, curr.WindowSeconds, curr.Enabled)
}

func runSetGlobalGateway(c *cmdContext) {
	stored, found, sErr := c.dir.GetSMTPGateway(directory.GlobalGateway)
	if sErr != nil {
		log.Fatalf("hermex-admin: set-global-gateway: %v", sErr)
	}
	if len(c.args) == 1 {
		printGatewaySummary("global SMTP", stored, found)
		return
	}
	arg1 := c.args[1]
	if arg1 == "off" || arg1 == "none" {
		if len(c.args) > 2 {
			log.Fatalf("hermex-admin: set-global-gateway: unexpected option %q after %s", c.args[2], arg1)
		}
		deleteGlobalGateway(c.dir)
		return
	}
	gw, remove, err := applyGatewayUpdateArgs(stored, found, c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: set-global-gateway: %v", err)
	}
	if remove {
		deleteGlobalGateway(c.dir)
		return
	}
	if err := c.dir.SetSMTPGateway(directory.GlobalGateway, gw); err != nil {
		log.Fatalf("hermex-admin: set-global-gateway: %v", err)
	}
	outf("global SMTP gateway configured to %s:%d (enabled=%t)\n", gw.Host, gw.Port, gw.Enabled)
}

func deleteGlobalGateway(dir *directory.SQLDirectory) {
	res, err := dir.DeleteSMTPGateway(directory.GlobalGateway)
	if err != nil {
		log.Fatalf("hermex-admin: set-global-gateway delete: %v", err)
	}
	if !res {
		log.Fatal("hermex-admin: set-global-gateway delete: no global SMTP gateway configured")
	}
	outln("global SMTP gateway removed")
}

func runListSenderRules(c *cmdContext) {
	rules, err := c.dir.ListSenderRules()
	if err != nil {
		log.Fatalf("hermex-admin: list-sender-rules: %v", err)
	}
	if len(rules) == 0 {
		outln("no sender rules configured")
		return
	}
	outf("%-6s %-35s %-10s %s\n", "ID", "PATTERN", "ACTION", "CREATED")
	for idx := range rules {
		r := rules[idx]
		tStr := time.Unix(r.CreatedAt, 0).Format("2006-01-02 15:04")
		outf("%-6d %-35s %-10s %s\n", r.ID, r.Pattern, r.Action, tStr)
	}
}

func runAddSenderRule(c *cmdContext) {
	pattern, action := strings.ToLower(c.args[1]), strings.ToLower(c.args[2])
	if action != directory.SenderAllow && action != directory.SenderBlock {
		log.Fatalf("hermex-admin: add-sender-rule: action must be 'allow' or 'block', got %q", action)
	}
	if err := c.dir.SetSenderRule(pattern, action); err != nil {
		log.Fatalf("hermex-admin: add-sender-rule: %v", err)
	}
	outf("sender rule added: %s -> %s\n", pattern, action)
}

func runDeleteSenderRule(c *cmdContext) {
	pattern := strings.ToLower(c.args[1])
	res, err := c.dir.DeleteSenderRule(pattern)
	if err != nil {
		log.Fatalf("hermex-admin: delete-sender-rule: %v", err)
	}
	if !res {
		log.Fatalf("hermex-admin: delete-sender-rule: rule %q not found", pattern)
	}
	outf("sender rule deleted: %s\n", pattern)
}

func runListAVQuarantine(c *cmdContext) {
	f := directory.AVQuarantineFilter{All: true, Limit: 200}
	for _, a := range c.args[1:] {
		if v, ok := strings.CutPrefix(a, "--status="); ok {
			f.Status = v
		} else if a == "--requests" {
			f.RequestsOnly = true
		} else if v, ok := strings.CutPrefix(a, "--limit="); ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				f.Limit = n
			}
		} else {
			log.Fatalf("hermex-admin: list-av-quarantine: unknown option %q", a)
		}
	}
	recs, err := c.dir.ListQuarantineFiltered(f)
	if err != nil {
		log.Fatalf("hermex-admin: list-av-quarantine: %v", err)
	}
	if len(recs) == 0 {
		outln("no messages in antivirus quarantine")
		return
	}
	outf("%-8s %-20s %-25s %-12s %-12s %s\n", "ID", "VIRUS", "SENDER", "STATUS", "REQUEST", "SUBJECT")
	for idx := range recs {
		r := recs[idx]
		outf("%-8d %-20s %-25s %-12s %-12s %s\n", r.ID, r.VirusName, r.MailFrom, r.Status, r.ReleaseRequestStatus, r.Subject)
	}
}

func runReleaseQuarantine(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil || id <= 0 {
		log.Fatalf("hermex-admin: release-quarantine: invalid ID %q", c.args[1])
	}
	var to []string
	reason := ""
	for _, a := range c.args[2:] {
		if v, ok := strings.CutPrefix(a, "--to="); ok {
			for addr := range strings.SplitSeq(v, ",") {
				if trimmed := strings.TrimSpace(addr); trimmed != "" {
					to = append(to, trimmed)
				}
			}
		} else if v, ok := strings.CutPrefix(a, "--reason="); ok {
			reason = v
		} else {
			log.Fatalf("hermex-admin: release-quarantine: unknown option %q", a)
		}
	}
	exec := newAVQuarantineExecutor(c.dir, c.cfg, nil)
	rec, deliveredTo, err := exec.Release(id, to, "cli", reason)
	if err != nil {
		log.Fatalf("hermex-admin: release-quarantine: %v", err)
	}
	outf("quarantine item %d (%s) released to %s\n", id, rec.Subject, strings.Join(deliveredTo, ", "))
}

func parseSpamHistoryLimit(args []string) (int, error) {
	limit := 200
	for idx := range args {
		a := args[idx]
		val, ok := strings.CutPrefix(a, "--limit=")
		if !ok {
			return 0, fmt.Errorf("unknown option %q", a)
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 {
			return 0, fmt.Errorf("invalid limit %q", val)
		}
		limit = n
	}
	return limit, nil
}

func runSpamHistory(c *cmdContext) {
	limit, err := parseSpamHistoryLimit(c.args[1:])
	if err != nil {
		log.Fatalf("hermex-admin: spam-history: %v", err)
	}
	verdicts, err := c.dir.RecentSpamVerdicts(limit)
	if err != nil {
		log.Fatalf("hermex-admin: spam-history: %v", err)
	}
	if len(verdicts) == 0 {
		outln("no recent spam verdicts recorded")
		return
	}
	outf("%-8s %-10s %-6s %-25s %s\n", "ID", "VERDICT", "SCORE", "SENDER", "REASONS")
	for idx := range verdicts {
		v := verdicts[idx]
		verdictLabel := "HAM"
		if v.Spam {
			verdictLabel = "SPAM"
		}
		outf("%-8d %-10s %-6d %-25s %s\n", v.ID, verdictLabel, v.Score, v.MailFrom, v.Reasons)
	}
}
