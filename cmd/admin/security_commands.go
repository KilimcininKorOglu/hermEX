package main

import (
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/mapi"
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
		note:    "configure greylisting: --delay, --lifetime, --whitelist-days",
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
		note:    "configure outbound recipient rate limits: --limit, --window",
		minArgs: 1, maxArgs: 0,
		run: runSetOutboundRate,
	},
	{
		name:    "set-global-gateway",
		args:    "<host:port> [options]...",
		note:    "configure global outbound SMTP relay gateway (--delete to clear)",
		minArgs: 2, maxArgs: 0,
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
		args:    "<id>",
		note:    "delete sender access rule by pattern",
		minArgs: 2, maxArgs: 2,
		run: runDeleteSenderRule,
	},
	{
		name:    "list-av-quarantine",
		note:    "list antivirus quarantined messages",
		minArgs: 0, maxArgs: 0,
		run: runListAVQuarantine,
	},
	{
		name:    "release-quarantine",
		args:    "<id>",
		note:    "release or remove an antivirus quarantined message",
		minArgs: 2, maxArgs: 2,
		run: runReleaseQuarantine,
	},
	{
		name:    "spam-history",
		args:    "[options]...",
		note:    "view recent antispam filter decisions",
		minArgs: 1, maxArgs: 0,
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
	case strings.HasPrefix(arg, "--dmarc-smtp-reject="):
		st.DMARCSMTPReject = strings.TrimPrefix(arg, "--dmarc-smtp-reject=") == "on"
	default:
		return fmt.Errorf("unknown option %q", arg)
	}
	return nil
}

func defaultAntispamSettings() directory.AntispamSettings {
	return directory.AntispamSettings{
		Threshold:   antispam.DefaultThreshold,
		SPFFail:     antispam.DefaultWeights.SPFFail,
		SPFSoftFail: antispam.DefaultWeights.SPFSoftFail,
		DKIMFail:    antispam.DefaultWeights.DKIMFail,
		DMARCFail:   antispam.DefaultWeights.DMARCFail,
		DNSBLHit:    antispam.DefaultWeights.DNSBLHit,
		BayesSpam:   antispam.DefaultWeights.BayesSpam,
		BayesProb:   antispam.DefaultBayesProb,
		SARulesHit:  antispam.DefaultWeights.SARulesHit,
		SAThreshold: antispam.DefaultSAThreshold,
	}
}

func runSetAntispam(c *cmdContext) {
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
	dirs, err := c.dir.Maildirs()
	if err != nil {
		log.Fatalf("hermex-admin: retrain-bayes: list maildirs: %v", err)
	}
	model := antispam.NewBayesModel()
	limit := 50
	if len(dirs) > 1 {
		limit = max(500/len(dirs), 50)
	}
	var nspam, nham, nbox int
	for idx := range dirs {
		st, err := objectstore.OpenExisting(dirs[idx])
		if err != nil {
			continue
		}
		nspam += trainBayesFolder(st, model, int64(mapi.PrivateFIDJunk), true, limit)
		nham += trainBayesFolder(st, model, int64(mapi.PrivateFIDInbox), false, limit)
		closeLogged("mailbox store", st)
		nbox++
	}
	if err := model.SaveFile(c.cfg.AntispamModelPath()); err != nil {
		log.Fatalf("hermex-admin: retrain-bayes: save model: %v", err)
	}
	outf("Bayesian filter retrained from %d mailboxes (%d spam, %d ham)\n", nbox, nspam, nham)
}

func parseGreylistFlags(args []string, t *directory.GreylistTimings) {
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--delay="):
			if n, err := strconv.ParseInt(strings.TrimPrefix(a, "--delay="), 10, 64); err == nil {
				t.MinDelay = n
			}
		case strings.HasPrefix(a, "--lifetime="):
			if n, err := strconv.ParseInt(strings.TrimPrefix(a, "--lifetime="), 10, 64); err == nil {
				t.UnconfirmedTTL = n
			}
		case strings.HasPrefix(a, "--confirmed-ttl="):
			if n, err := strconv.ParseInt(strings.TrimPrefix(a, "--confirmed-ttl="), 10, 64); err == nil {
				t.ConfirmedTTL = n
			}
		}
	}
}

func runSetGreylist(c *cmdContext) {
	on := c.args[1] == "on" || c.args[1] == "true"
	if err := c.dir.SetGreylistEnabled(on); err != nil {
		log.Fatalf("hermex-admin: set-greylist: %v", err)
	}
	if len(c.args) > 2 {
		timings, found, err := c.dir.GetGreylistTimings()
		if err != nil || !found {
			timings = directory.GreylistTimings{MinDelay: 300, UnconfirmedTTL: 86400, ConfirmedTTL: 30 * 86400}
		}
		parseGreylistFlags(c.args[2:], &timings)
		if err := c.dir.SetGreylistTimings(timings); err != nil {
			log.Fatalf("hermex-admin: set-greylist timings: %v", err)
		}
	}
	outf("greylisting set to %t\n", on)
}

func runSetMessageSize(c *cmdContext) {
	if len(c.args) == 1 {
		ms, found, err := c.dir.GetMessageSizeSettings()
		if err != nil {
			log.Fatalf("hermex-admin: set-message-size: %v", err)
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

func parseOutboundRateFlags(args []string, s *directory.OutboundSettings) {
	for idx := range args {
		a := args[idx]
		switch {
		case strings.HasPrefix(a, "--limit="):
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "--limit=")); err == nil {
				s.RecipientCap = n
			}
		case strings.HasPrefix(a, "--window="):
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "--window=")); err == nil {
				s.WindowSeconds = n
			}
		case a == "--enable":
			s.Enabled = true
		case a == "--disable":
			s.Enabled = false
		}
	}
}

func runSetOutboundRate(c *cmdContext) {
	curr, found, err := c.dir.GetOutboundSettings()
	if err != nil || !found {
		curr = directory.OutboundSettings{Enabled: true, RecipientCap: 500, WindowSeconds: 3600}
	}
	parseOutboundRateFlags(c.args[1:], &curr)
	if err := c.dir.SetOutboundSettings(curr); err != nil {
		log.Fatalf("hermex-admin: set-outbound-rate: %v", err)
	}
	outf("outbound rate limit set to %d recipients per %d seconds (enabled: %t)\n", curr.RecipientCap, curr.WindowSeconds, curr.Enabled)
}

func runSetGlobalGateway(c *cmdContext) {
	addr := c.args[1]
	if addr == "--delete" || addr == "off" || addr == "none" {
		deleteGlobalGateway(c.dir)
		return
	}
	configureGlobalGateway(c.dir, addr, c.args[2:])
}

func deleteGlobalGateway(dir *directory.SQLDirectory) {
	if res, err := dir.DeleteSMTPGateway(directory.GlobalGateway); err != nil || !res {
		log.Fatalf("hermex-admin: set-global-gateway delete: %v", err)
	}
	outln("global SMTP gateway removed")
}

func configureGlobalGateway(dir *directory.SQLDirectory, addr string, flags []string) {
	host, port, err := parseHostPort(addr)
	if err != nil {
		log.Fatalf("hermex-admin: set-global-gateway: %v", err)
	}
	gw := directory.SMTPGateway{Enabled: true, Host: host, Port: port, Encryption: directory.GatewaySTARTTLS}
	if stored, found, sErr := dir.GetSMTPGateway(directory.GlobalGateway); sErr == nil && found {
		gw.Password = stored.Password
	}
	if parseGatewayFlags(flags, &gw) {
		deleteGlobalGateway(dir)
		return
	}
	if err := dir.SetSMTPGateway(directory.GlobalGateway, gw); err != nil {
		log.Fatalf("hermex-admin: set-global-gateway: %v", err)
	}
	outf("global SMTP gateway configured to %s:%d\n", gw.Host, gw.Port)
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
	recs, err := c.dir.ListQuarantine(nil, true, 200)
	if err != nil {
		log.Fatalf("hermex-admin: list-av-quarantine: %v", err)
	}
	if len(recs) == 0 {
		outln("no messages in antivirus quarantine")
		return
	}
	outf("%-8s %-20s %-25s %-25s %s\n", "ID", "VIRUS", "SENDER", "STATUS", "SUBJECT")
	for idx := range recs {
		r := recs[idx]
		outf("%-8d %-20s %-25s %-25s %s\n", r.ID, r.VirusName, r.MailFrom, r.Status, r.Subject)
	}
}

func runReleaseQuarantine(c *cmdContext) {
	id, err := strconv.ParseInt(c.args[1], 10, 64)
	if err != nil {
		log.Fatalf("hermex-admin: release-quarantine: invalid ID %q", c.args[1])
	}
	rec, ok, err := c.dir.GetQuarantine(id)
	if err != nil || !ok {
		log.Fatalf("hermex-admin: release-quarantine: item %d not found: %v", id, err)
	}
	if err := c.dir.DeleteQuarantine(id); err != nil {
		log.Fatalf("hermex-admin: release-quarantine: %v", err)
	}
	outf("quarantine item %d (%s) released/removed\n", id, rec.Subject)
}

func runSpamHistory(c *cmdContext) {
	verdicts, err := c.dir.RecentSpamVerdicts(200)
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
