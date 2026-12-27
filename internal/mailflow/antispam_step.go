package mailflow

import (
	"fmt"
	"net"
	"strings"

	"hermex/internal/antispam"
	"hermex/internal/directory"
)

func (s *simState) runAntispamStep() {
	cfg, threshold, err := s.loadAntispamConfig()
	step := StepResult{Stage: "antispam", Status: "ok"}
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "antispam settings read failed; using defaults")
	}
	var scorer *antispam.Scorer
	mode := "offline"
	if s.req.RunDNSChecks {
		scorer = antispam.New(cfg.Weights, threshold)
		mode = "live_dns"
	} else {
		checks := s.buildOfflineAntispamChecks()
		scorer = antispam.NewWithChecks(cfg.Weights, threshold, checks)
	}
	scorer.SetConfig(&cfg)
	bayesLoaded := s.attachBayes(scorer, &step)
	saSource := s.attachSARules(scorer, &step)
	s.attachAccessRules(scorer, &step)

	ip := net.ParseIP(strings.TrimSpace(s.req.ClientIP))
	v := scorer.Score(antispam.Input{
		Raw:        s.msg.Raw,
		ClientIP:   ip,
		HeloName:   s.msg.HeloName,
		MailFrom:   s.msg.Sender,
		FromDomain: s.msg.FromDomain,
	})
	applySimulatedDMARCOverride(&v, s.req, cfg)
	s.resp.Antispam = AntispamSummary{
		Mode:          mode,
		Score:         v.Score,
		Threshold:     threshold,
		Spam:          v.Spam,
		AccessMatched: v.AccessMatched,
		AccessAction:  v.AccessAction,
		SPF:           string(v.SPF),
		DKIM:          string(v.DKIM),
		DMARC:         string(v.DMARC),
		DMARCPolicy:   v.DMARCPolicy,
		DMARCReject:   v.DMARCReject,
		BayesLoaded:   bayesLoaded,
		BayesProb:     v.BayesProb,
		SASource:      saSource,
		SAScore:       v.SAScore,
		SAHits:        v.SAHits,
		DNSBL:         v.DNSBL,
		URIBL:         v.URIBLMatches,
		Reasons:       v.Reasons,
	}
	if v.DMARCReject {
		step.Status = "block"
	} else if v.Spam {
		step.Status = "warn"
	}
	step.Summary = fmt.Sprintf("mode=%s score=%d/%d spam=%t bayes=%.2f sa=%.1f", mode, v.Score, threshold, v.Spam, v.BayesProb, v.SAScore)
	step.Details = map[string]any{
		"spf": v.SPF, "dkim": v.DKIM, "dmarc": v.DMARC,
		"bayes_prob": v.BayesProb, "sa_score": v.SAScore, "sa_hits": v.SAHits,
		"access_action": v.AccessAction, "reasons": v.Reasons,
	}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) loadAntispamConfig() (antispam.Config, int, error) {
	cfg := antispam.Config{
		Weights:     antispam.DefaultWeights,
		Threshold:   antispam.DefaultThreshold,
		BayesProb:   antispam.DefaultBayesProb,
		SAThreshold: antispam.DefaultSAThreshold,
	}
	st, found, err := s.deps.Dir.GetAntispamSettings()
	if err != nil || !found {
		return cfg, cfg.Threshold, err
	}
	cfg.Weights = antispam.Weights{
		SPFFail: st.SPFFail, SPFSoftFail: st.SPFSoftFail,
		DKIMFail: st.DKIMFail, DMARCFail: st.DMARCFail,
		DNSBLHit: st.DNSBLHit, URIBLHit: st.URIBLHit,
		AbuseIPDBHit: st.AbuseIPDBHit, VirusTotalHit: st.VirusTotalHit,
		BayesSpam: st.BayesSpam, SARulesHit: st.SARulesHit,
	}
	if st.Threshold > 0 {
		cfg.Threshold = st.Threshold
	}
	cfg.Zones = antispam.ParseZones(st.Zones)
	cfg.URIBLZones = antispam.ParseZones(st.URIBLZones)
	if st.BayesProb > 0 {
		cfg.BayesProb = st.BayesProb
	}
	if st.SAThreshold > 0 {
		cfg.SAThreshold = st.SAThreshold
	}
	cfg.DMARCSMTPReject = st.DMARCSMTPReject
	cfg.SpamhausDQSKey = st.SpamhausDQSKey
	cfg.AbuseIPDBAPIKey = st.AbuseIPDBAPIKey
	cfg.AbuseIPDBMinScore = st.AbuseIPDBMinScore
	cfg.VirusTotalAPIKey = st.VirusTotalAPIKey
	cfg.VirusTotalMinMalicious = st.VirusTotalMinMalicious
	return cfg, cfg.Threshold, nil
}

func (s *simState) buildOfflineAntispamChecks() antispam.CheckFuncs {
	checks := antispam.CheckFuncs{}
	if v := strings.ToLower(strings.TrimSpace(s.req.SimulatedSPF)); v != "" {
		checks.CheckSPF = func(net.IP, string, string) antispam.AuthResult { return antispam.AuthResult(v) }
	}
	if v := strings.ToLower(strings.TrimSpace(s.req.SimulatedDKIM)); v != "" {
		checks.CheckDKIM = func([]byte) []antispam.DKIMResult {
			return []antispam.DKIMResult{{Domain: s.msg.FromDomain, Valid: v == string(antispam.AuthPass)}}
		}
	}
	if pol := strings.ToLower(strings.TrimSpace(s.req.SimulatedPolicy)); pol != "" {
		checks.LookupDMARC = func(string) (antispam.DMARCPolicy, bool) {
			return antispam.DMARCPolicy{Policy: pol}, true
		}
	}
	if s.req.SimulatedDNSBL {
		checks.CheckDNSBL = func(net.IP, string) bool { return true }
	}
	if s.req.SimulatedURIBL {
		checks.CheckURIBL = func([]byte, []string) []string { return []string{"simulated-uribl.invalid"} }
	}
	return checks
}

func applySimulatedDMARCOverride(v *antispam.Verdict, req SimulateRequest, cfg antispam.Config) {
	if req.RunDNSChecks {
		return
	}
	want := strings.ToLower(strings.TrimSpace(req.SimulatedDMARC))
	if want == "" {
		return
	}
	v.DMARC = antispam.AuthResult(want)
	if pol := strings.ToLower(strings.TrimSpace(req.SimulatedPolicy)); pol != "" {
		v.DMARCPolicy = pol
	}
	if want == string(antispam.AuthFail) && (v.DMARCPolicy == "reject" || v.DMARCPolicy == "quarantine") {
		v.DMARCReject = true
		v.Score += cfg.Weights.DMARCFail
		v.Spam = true
		v.Reasons = append(v.Reasons, "Simulated DMARC fail ("+v.DMARCPolicy+")")
	}
}

func (s *simState) attachBayes(scorer *antispam.Scorer, step *StepResult) bool {
	if s.deps.LoadBayes == nil {
		return false
	}
	m, err := s.deps.LoadBayes()
	if err != nil {
		step.Warnings = append(step.Warnings, "bayes model unavailable")
		return false
	}
	if m == nil {
		return false
	}
	scorer.SetModel(m)
	return true
}

func (s *simState) attachSARules(scorer *antispam.Scorer, step *StepResult) string {
	if s.deps.LoadSARules == nil {
		return ""
	}
	rs, src, err := s.deps.LoadSARules()
	if err != nil {
		step.Warnings = append(step.Warnings, "sa rules unavailable")
		return ""
	}
	if rs == nil {
		return ""
	}
	scorer.SetRules(rs)
	return src
}

func (s *simState) attachAccessRules(scorer *antispam.Scorer, step *StepResult) {
	rules, err := s.deps.Dir.ListSenderRules()
	if err != nil {
		step.Warnings = append(step.Warnings, "sender access rules unavailable")
		return
	}
	m := make(map[string]string, len(rules))
	for i := range rules {
		m[strings.ToLower(strings.TrimSpace(rules[i].Pattern))] = rules[i].Action
	}
	scorer.SetAccess(antispam.NewAccessList(m))
}

func (s *simState) recipientSpamDecision(maildir string) (thresh int, spam bool, note string) {
	thresh = s.resp.Antispam.Threshold
	if maildir != "" {
		if ov, ok, err := s.deps.Dir.SpamThresholdForMaildir(maildir); err == nil && ok && ov > 0 {
			thresh = ov
		}
	}
	spam = s.resp.Antispam.Score >= thresh
	if s.resp.Antispam.AccessMatched {
		spam = s.resp.Antispam.Spam
	}
	if maildir == "" {
		return thresh, spam, ""
	}
	return applyRecipientAccessOverride(s.deps.Dir, maildir, s.msg.Sender, s.msg.FromDomain, s.resp.Antispam, thresh, spam)
}

func applyRecipientAccessOverride(dir Directory, maildir, sender, fromDomain string, base AntispamSummary, thresh int, spam bool) (int, bool, string) {
	if base.AccessAction == antispam.AccessBlock || base.DMARCReject {
		return thresh, true, "operator block or DMARC reject takes precedence"
	}
	userRules, err := dir.RecipientRulesForMaildir(maildir)
	if err != nil || len(userRules) == 0 {
		return thresh, spam, ""
	}
	act := antispam.NewAccessList(userRules).Action(sender, fromDomain)
	if act == antispam.AccessBlock {
		return thresh, true, "recipient block rule matched"
	}
	if act == antispam.AccessAllow {
		return thresh, false, "recipient allow rule matched"
	}
	return thresh, spam, ""
}

func ensureNoDuplicateRuleMode(mode string) string {
	if directory.ValidSieveRuleMode(mode) {
		return mode
	}
	return directory.DefaultSieveRuleMode
}
