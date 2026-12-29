package mailflow

import (
	"fmt"
	"slices"
	"strings"

	"hermex/internal/antibec"
	"hermex/internal/antivirus"
	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/journal"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/sieve"
	"hermex/internal/signature"
	"hermex/internal/transportrule"
)

func (s *simState) runSpamTrapStep() string {
	step := StepResult{Stage: "spam_trap", Status: "ok"}
	if s.msg.AuthUser != "" {
		step.Summary = "skipped (authenticated submission)"
		s.resp.Steps = append(s.resp.Steps, step)
		return ""
	}
	cfg, err := s.deps.Dir.GetSpamTrapSettings()
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "could not load spam trap settings")
		s.resp.Steps = append(s.resp.Steps, step)
		return ""
	}
	if !cfg.Enabled {
		step.Summary = "disabled"
		s.resp.Steps = append(s.resp.Steps, step)
		return ""
	}
	if action, blocked := s.evalSpamTrapIP(cfg, &step); blocked {
		s.resp.Steps = append(s.resp.Steps, step)
		return action
	}
	action := s.evalSpamTrapRecipients(cfg, &step)
	s.resp.Steps = append(s.resp.Steps, step)
	return action
}

func (s *simState) evalSpamTrapIP(cfg directory.SpamTrapSettings, step *StepResult) (string, bool) {
	ip := strings.TrimSpace(s.req.ClientIP)
	if ip == "" || directory.IsSpamTrapIPExempt(ip, cfg.ExemptIPs) {
		return "", false
	}
	blk, found, err := s.deps.Dir.IsSpamTrapIPBlocked(ip, s.now.Unix())
	if err != nil || !found {
		return "", false
	}
	step.Status = "block"
	step.Summary = "client IP blocked by spam trap policy: " + blk.IP
	step.Details = map[string]any{"blocked_ip": blk.IP, "reason": blk.Reason, "expires_at": blk.ExpiresAt}
	s.resp.Warnings = append(s.resp.Warnings, "550 5.7.1 client IP blocked due to spam trap activity")
	return "reject", true
}

func (s *simState) evalSpamTrapRecipients(cfg directory.SpamTrapSettings, step *StepResult) string {
	var hits []map[string]any
	effectiveAction := cfg.DefaultSMTPAction
	for i := range s.msg.Recipients {
		trap, found, err := s.deps.Dir.LookupActiveSpamTrap(s.msg.Recipients[i])
		if err != nil || !found {
			continue
		}
		act := trap.SMTPAction
		if act == "" {
			act = cfg.DefaultSMTPAction
		}
		if act == directory.SpamTrapActionReject {
			effectiveAction = directory.SpamTrapActionReject
		}
		hits = append(hits, map[string]any{"address": trap.Address, "trap_type": trap.TrapType, "action": act})
	}
	if len(hits) == 0 {
		step.Summary = "no spam trap match"
		return ""
	}
	step.Status = "warn"
	step.Summary = fmt.Sprintf("matched %d spam trap(s); action=%s auto_train_bayes=%t", len(hits), effectiveAction, cfg.AutoTrainBayes)
	step.Details = map[string]any{
		"hits": hits, "action": effectiveAction, "auto_train_bayes": cfg.AutoTrainBayes,
		"auto_block_ip": cfg.AutoBlockIP, "auto_block_domain": cfg.AutoBlockDomain,
		"drop_mixed_recipients": cfg.DropMixedRecipients,
	}
	if len(hits) == len(s.msg.Recipients) || cfg.DropMixedRecipients {
		if effectiveAction == directory.SpamTrapActionReject {
			return "reject"
		}
		return "drop"
	}
	return ""
}

func (s *simState) runCentralSignatureStep() {
	step := StepResult{Stage: "central_signature", Status: "ok"}
	cDir, ok := s.deps.Dir.(signature.Directory)
	if !ok {
		step.Summary = "central signatures unavailable"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	if s.resp.Direction == "inbound" && s.msg.AuthUser == "" {
		step.Summary = "skipped (unauthenticated inbound message)"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	sigDir := directory.SignatureDirectionExternal
	if s.resp.Direction == "internal" {
		sigDir = directory.SignatureDirectionInternal
	}
	prev, err := signature.Preview(cDir, s.msg.Sender, sigDir, s.now, nil)
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "central signature lookup failed")
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	if !prev.Matched {
		step.Summary = "no matching central signature or banner"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	step.Summary = fmt.Sprintf("direction=%s template=%q banners=%d suppress_personal=%t", sigDir, prev.TemplateName, len(prev.Banners), prev.SuppressPersonal)
	step.Details = map[string]any{
		"direction":         sigDir,
		"template_id":       prev.TemplateID,
		"template_name":     prev.TemplateName,
		"suppress_personal": prev.SuppressPersonal,
		"banner_count":      len(prev.Banners),
	}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) runArchivePolicyStep() {
	step := StepResult{Stage: "archive_policy", Status: "ok"}
	dom := firstRecipientDomain(s.msg.Recipients)
	if s.resp.Direction == "outbound" {
		dom = addrDomain(s.msg.Sender)
	}
	pol, _, err := s.deps.Dir.EffectiveDomainArchivePolicy(dom)
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "could not load archive policy")
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	if !pol.Enabled {
		step.Summary = "archive policy disabled"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	avPol := antivirus.ArchivePolicy{
		Enabled: pol.Enabled, EncryptedAction: pol.EncryptedAction, BombAction: pol.BombAction,
		MaxRatio: pol.MaxRatio, MaxUncompressedBytes: pol.MaxUncompressedBytes,
		MaxEntries: pol.MaxEntries, MaxDepth: pol.MaxDepth, ExemptOfficeEncrypted: pol.ExemptOfficeEncrypted,
	}
	res := antivirus.InspectMessageArchives(s.msg.Raw, avPol)
	switch res.Action {
	case antivirus.ArchiveActionReject:
		step.Status = "block"
	case antivirus.ArchiveActionQuarantine, antivirus.ArchiveActionWarn:
		step.Status = "warn"
	}
	step.Summary = fmt.Sprintf("findings=%d action=%s", len(res.Findings), res.Action)
	step.Details = map[string]any{"action": res.Action, "findings": res.Findings}
	s.resp.Steps = append(s.resp.Steps, step)
}

func firstRecipientDomain(rcpts []string) string {
	for i := range rcpts {
		if d := addrDomain(rcpts[i]); d != "" {
			return d
		}
	}
	return ""
}

func (s *simState) runAntiBECStep() {
	step := StepResult{Stage: "antibec", Status: "ok"}
	if len(s.localDoms) == 0 {
		step.Summary = "skipped (no local recipient domain)"
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	findings := make([]map[string]any, 0, len(s.localDoms))
	for domID, orgID := range s.localDoms {
		res, ok, err := s.evalAntiBECScope(domID, orgID)
		if err != nil {
			step.Status = "warn"
			step.Warnings = append(step.Warnings, "anti-bec evaluation failed")
			continue
		}
		if !ok {
			continue
		}
		findings = append(findings, map[string]any{
			"domain_id": domID, "is_external": res.IsExternal, "bec_matched": res.BECMatched,
			"match_type": res.MatchType, "action": res.Action, "matched_target": res.MatchedTarget,
			"sender_domain": res.SenderDomain, "reason": res.Reason, "apply_banner": res.ApplyBanner,
			"subject_prefix": res.SubjectPrefix,
		})
		if res.Action == directory.AntiBECActionReject || res.Action == directory.AntiBECActionQuarantine {
			step.Status = "warn"
		}
	}
	step.Summary = fmt.Sprintf("evaluated %d local domain scope(s)", len(findings))
	step.Details = map[string]any{"scopes": findings}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) evalAntiBECScope(domID, orgID int64) (antibec.EvalResult, bool, error) {
	pol, err := s.deps.Dir.EffectiveAntiBECPolicy(domID, orgID)
	if err != nil {
		return antibec.EvalResult{}, false, err
	}
	internalDoms, err := s.antiBECInternalDomains(domID, orgID)
	if err != nil {
		return antibec.EvalResult{}, false, err
	}
	vips, err := s.deps.Dir.EffectiveAntiBECVIPs(domID, orgID)
	if err != nil {
		return antibec.EvalResult{}, false, err
	}
	if pol.AutoProtectDirectory {
		if dirVIPs, dErr := s.deps.Dir.ListAntiBECDirectoryVIPs(domID, orgID); dErr == nil {
			vips = append(vips, dirVIPs...)
		}
	}
	cands := make([]antibec.VIPCandidate, 0, len(vips))
	for i := range vips {
		cands = append(cands, antibec.VIPCandidate{
			DisplayName: vips[i].DisplayName,
			Email:       vips[i].Email,
		})
	}
	res := antibec.Evaluate(antibec.EvalInput{
		EnvelopeFrom:    s.msg.Sender,
		RawMessage:      s.msg.Raw,
		InternalDomains: internalDoms,
		Policy:          pol,
		VIPs:            cands,
	})
	return res, true, nil
}

func (s *simState) antiBECInternalDomains(domID, orgID int64) ([]string, error) {
	doms, err := s.deps.Dir.ListDomains()
	if err != nil {
		return nil, err
	}
	var out []string
	scopeIDs := map[int64]bool{}
	for i := range doms {
		d := doms[i]
		if d.Status == 0 && domainInAntiBECScope(d, domID, orgID) {
			out = append(out, strings.ToLower(strings.TrimSpace(d.Name)))
			scopeIDs[d.ID] = true
		}
	}
	return s.appendAntiBECAliasDomains(scopeIDs, out), nil
}

func domainInAntiBECScope(d directory.DomainInfo, domID, orgID int64) bool {
	return d.ID == domID || (orgID > 0 && d.OrgID == orgID)
}

func (s *simState) appendAntiBECAliasDomains(scopeIDs map[int64]bool, out []string) []string {
	aliases, err := s.deps.Dir.ListDomainAliases()
	if err != nil {
		return out
	}
	for i := range aliases {
		if aliases[i].Status == 0 && scopeIDs[aliases[i].TargetDomainID] {
			out = append(out, strings.ToLower(strings.TrimSpace(aliases[i].AliasDomain)))
		}
	}
	return out
}

func (s *simState) runTransportAndModerationStep() map[string]string {
	trBlocked := map[string]string{}
	step := StepResult{Stage: "transport_rules", Status: "ok"}
	rules, err := s.deps.Dir.ListActiveTransportRules()
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "could not load active transport rules")
		s.resp.Steps = append(s.resp.Steps, step)
		return trBlocked
	}
	msg := transportrule.Extract(s.msg.Raw, transportrule.RulesNeedBody(rules))
	res, err := transportrule.Evaluate(rules, transportrule.EvalInput{
		Sender: s.msg.Sender, Recipients: s.msg.Recipients, AuthUser: s.msg.AuthUser,
		Msg: msg, Resolver: domainResolver{dir: s.deps.Dir},
	})
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "transport rule evaluation failed")
		s.resp.Steps = append(s.resp.Steps, step)
		return trBlocked
	}
	recordTransportOutcome(res, trBlocked, &s.resp, &step)
	s.resp.Steps = append(s.resp.Steps, step)
	s.appendModerationStep(res.Moderated)
	return trBlocked
}

func recordTransportOutcome(res transportrule.EvalResult, trBlocked map[string]string, resp *SimulateResponse, step *StepResult) {
	for i := range res.Blocked {
		trBlocked[strings.ToLower(res.Blocked[i].Recipient)] = "block"
	}
	for i := range res.Dropped {
		trBlocked[strings.ToLower(res.Dropped[i].Recipient)] = "drop"
	}
	for i := range res.Moderated {
		for j := range res.Moderated[i].Recipients {
			trBlocked[strings.ToLower(res.Moderated[i].Recipients[j])] = "moderate"
		}
	}
	for i := range res.Deliveries {
		for j := range res.Deliveries[i].AddHeaders {
			op := res.Deliveries[i].AddHeaders[j]
			resp.AddedHeaders = append(resp.AddedHeaders, op.Name+": "+op.Value)
		}
	}
	if len(res.Blocked) > 0 || len(res.Dropped) > 0 || len(res.Moderated) > 0 {
		step.Status = "warn"
	}
	step.Summary = fmt.Sprintf("deliver=%d block=%d drop=%d moderate=%d", len(res.Deliveries), len(res.Blocked), len(res.Dropped), len(res.Moderated))
	step.Details = map[string]any{"deliveries": res.Deliveries, "blocked": res.Blocked, "dropped": res.Dropped, "moderated": res.Moderated}
}

func (s *simState) appendModerationStep(batches []transportrule.ModeratedBatch) {
	modSet, found, err := s.deps.Dir.GetModerationSettings()
	step := StepResult{Stage: "moderation", Status: "ok"}
	if err != nil {
		step.Warnings = append(step.Warnings, "could not read moderation settings")
	}
	expHours := 48
	if found && modSet.DefaultExpireHours > 0 {
		expHours = modSet.DefaultExpireHours
	}
	if len(batches) > 0 {
		step.Status = "warn"
		step.Summary = fmt.Sprintf("%d batch(es) would enter moderation queue (expire=%dh)", len(batches), expHours)
	} else {
		step.Summary = "not moderated"
	}
	step.Details = map[string]any{"batches": len(batches), "default_expire_hours": expHours}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) runDLPStep() string {
	step := StepResult{Stage: "dlp", Status: "ok"}
	rules, err := s.deps.Dir.ListActiveDLPRules()
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "could not load active DLP rules")
		s.resp.Steps = append(s.resp.Steps, step)
		return ""
	}
	res, err := dlp.Evaluate(rules, dlp.EvalInput{
		Sender: s.msg.Sender, Recipients: s.msg.Recipients, Raw: s.msg.Raw, Resolver: domainResolver{dir: s.deps.Dir},
	})
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "DLP evaluation failed")
		s.resp.Steps = append(s.resp.Steps, step)
		return ""
	}
	if res.Decision == "block" {
		step.Status = "block"
	} else if res.Decision != "" && res.Decision != "audit" {
		step.Status = "warn"
	}
	step.Summary = fmt.Sprintf("matched=%d decision=%s", len(res.Matched), firstNonEmpty(res.Decision, "none"))
	step.Details = map[string]any{"decision": res.Decision, "allow_override": res.AllowOverride, "matched": res.Matched}
	s.resp.Steps = append(s.resp.Steps, step)
	return res.Decision
}

func (s *simState) runJournalingStep() {
	step := StepResult{Stage: "journaling", Status: "ok"}
	rules, err := s.deps.Dir.ListActiveJournalRules()
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "could not load journal rules")
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	matched, err := journal.MatchJournalRules(rules, domainResolver{dir: s.deps.Dir}, journal.EvalContext{
		Sender: s.msg.Sender, Recipients: s.msg.Recipients, Raw: s.msg.Raw, Now: s.now,
	})
	if err != nil {
		step.Status = "warn"
		step.Warnings = append(step.Warnings, "journal rule evaluation failed")
		s.resp.Steps = append(s.resp.Steps, step)
		return
	}
	for i := range matched {
		if !slices.Contains(s.resp.JournalTargets, matched[i].JournalEmail) {
			s.resp.JournalTargets = append(s.resp.JournalTargets, matched[i].JournalEmail)
		}
	}
	step.Summary = fmt.Sprintf("matched=%d journal rule(s)", len(matched))
	step.Details = map[string]any{"targets": s.resp.JournalTargets}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) runDeliveryStep(trBlocked map[string]string, dlpAction string) {
	sieveStep := StepResult{Stage: "sieve", Status: "ok"}
	rulesStep := StepResult{Stage: "inbox_rules", Status: "ok"}
	sieveDetails := make([]map[string]any, 0, len(s.routes))
	ruleDetails := make([]map[string]any, 0, len(s.routes))

	for i := range s.routes {
		rr := s.routes[i]
		out := s.evaluateRecipientOutcome(rr, trBlocked, dlpAction, &sieveDetails, &ruleDetails)
		s.resp.Outcomes = append(s.resp.Outcomes, out)
	}
	sieveStep.Summary = fmt.Sprintf("evaluated %d local target(s)", len(sieveDetails))
	sieveStep.Details = map[string]any{"targets": sieveDetails}
	rulesStep.Summary = fmt.Sprintf("evaluated %d local target(s)", len(ruleDetails))
	rulesStep.Details = map[string]any{"targets": ruleDetails}
	s.resp.Steps = append(s.resp.Steps, sieveStep, rulesStep)
}

func (s *simState) evaluateRecipientOutcome(rr resolvedRecipient, trBlocked map[string]string, dlpAction string, sieveDetails, ruleDetails *[]map[string]any) RecipientOutcome {
	out := RecipientOutcome{
		Address: rr.Original, RouteKind: rr.Kind, AliasFrom: rr.AliasFrom,
		DynamicGroup: rr.DynamicGroup, SpamScore: s.resp.Antispam.Score,
		SpamThreshold: s.resp.Antispam.Threshold, SpamVerdict: s.resp.Antispam.Spam,
		Action: "deliver", Notes: slices.Clone(rr.Notes),
	}
	if act := trBlocked[strings.ToLower(rr.Original)]; act != "" {
		out.Action = act
		return out
	}
	if dlpAction == "block" || dlpAction == "quarantine" {
		out.Action = dlpAction
		return out
	}
	if rr.Kind == "reject" {
		out.Action = "reject"
		return out
	}
	if len(rr.LocalTargets) == 0 {
		out.Action = "relay"
		out.ResolvedTo = slices.Clone(rr.ExtTargets)
		return out
	}
	for i := range rr.LocalTargets {
		s.simulateLocalTarget(rr.LocalTargets[i], &out, sieveDetails, ruleDetails)
	}
	return out
}

func (s *simState) simulateLocalTarget(lt localTarget, out *RecipientOutcome, sieveDetails, ruleDetails *[]map[string]any) {
	out.ResolvedTo = append(out.ResolvedTo, lt.Canon)
	thresh, spam, note := s.recipientSpamDecision(lt.Maildir)
	out.SpamThreshold = thresh
	out.SpamVerdict = spam
	if note != "" {
		out.Notes = append(out.Notes, note)
	}
	out.FinalFolder = "Inbox"
	if spam {
		out.FinalFolder = "Junk Email"
	}
	mode, err := s.deps.Dir.EffectiveSieveRuleMode(addrDomain(lt.Address))
	if err != nil {
		mode = directory.DefaultSieveRuleMode
	}
	out.RuleMode = ensureNoDuplicateRuleMode(mode)
	st, err := s.deps.OpenStore(lt.Maildir)
	if err != nil {
		out.Notes = append(out.Notes, "mailbox store not accessible on this pod (skipped sieve/inbox rules)")
		return
	}
	defer closeStoreQuietly(st, &out.Notes)
	s.runMailboxFiltersReadOnly(st, lt, thresh, spam, out, sieveDetails, ruleDetails)
}

func closeStoreQuietly(st *objectstore.Store, notes *[]string) {
	if err := st.Close(); err != nil {
		*notes = append(*notes, "store close warning")
	}
}

func (s *simState) runMailboxFiltersReadOnly(st *objectstore.Store, lt localTarget, thresh int, spam bool, out *RecipientOutcome, sieveDetails, ruleDetails *[]map[string]any) {
	s.simulateSieve(st, lt, thresh, spam, out, sieveDetails)
	if out.RuleMode != directory.SieveRuleModeSieveOnly {
		s.simulateInboxRules(st, lt, out, ruleDetails)
	}
}

func (s *simState) simulateSieve(st *objectstore.Store, lt localTarget, thresh int, spam bool, out *RecipientOutcome, details *[]map[string]any) {
	rec, hasActive, err := st.GetActiveSieveScript()
	if err != nil || !hasActive {
		*details = append(*details, map[string]any{"recipient": lt.Canon, "active": false})
		return
	}
	if priv, ok := s.deps.Dir.Privileges(lt.Canon); ok && !priv.Sieve {
		*details = append(*details, map[string]any{"recipient": lt.Canon, "active": true, "skipped": "sieve privilege disabled"})
		return
	}
	sc, err := sieve.Parse(rec.Script)
	if err != nil {
		*details = append(*details, map[string]any{"recipient": lt.Canon, "script": rec.Name, "error": "parse failed"})
		return
	}
	in := s.buildSimSieveInput(st, lt, thresh, spam)
	res := sieve.Evaluate(sc, in)
	out.SieveScript = rec.Name
	acts := summarizeSieveOutcome(res, out)
	*details = append(*details, map[string]any{"recipient": lt.Canon, "script": rec.Name, "actions": acts})
}

func (s *simState) buildSimSieveInput(st *objectstore.Store, lt localTarget, thresh int, spam bool) sieve.Input {
	cfg, found, err := s.deps.Dir.GetSieveSettings()
	opts := sieve.Options{PlusAddressing: s.deps.Dir.PlusAddressingEnabled(addrDomain(lt.Address))}
	if err == nil && found {
		opts.MaxActions = cfg.MaxActions
		opts.MaxRedirects = cfg.MaxRedirects
		opts.MinVacationSeconds = cfg.MinVacationSeconds
		opts.MaxVacationSeconds = cfg.MaxVacationSeconds
		opts.MaxENotifyActions = cfg.ENotifyMaxPerMessage
		opts.ENotifyWebhookEnabled = cfg.ENotifyWebhookEnabled
	}
	return sieve.Input{
		Raw: s.msg.Raw, EnvelopeFrom: s.msg.Sender, EnvelopeTo: lt.Address,
		OwnerAddrs: []string{lt.Canon, lt.Address}, Now: s.now,
		Mailboxes:  simMailboxLookup{st: st},
		MailboxIDs: mta.NewSieveMailboxIDLookup(st),
		ExtLists:   mta.NewSieveExtListLookup(st, s.deps.Dir, lt.Address, addrDomain(lt.Address)),
		Scripts:    simScriptLookup{st: st, dir: s.deps.Dir, domain: addrDomain(lt.Address)},
		Spam:       sieve.SpamInfo{Tested: true, Score: s.resp.Antispam.Score, Threshold: thresh, Spam: spam},
		Options:    opts,
	}
}

func summarizeSieveOutcome(res sieve.Outcome, out *RecipientOutcome) []string {
	var acts []string
	if res.Reject != "" {
		acts = append(acts, "reject")
		out.Action = "reject"
	}
	for i := range res.FileInto {
		acts = append(acts, "fileinto:"+res.FileInto[i].Mailbox)
		out.FinalFolder = res.FileInto[i].Mailbox
	}
	for i := range res.Redirects {
		acts = append(acts, "redirect:"+res.Redirects[i].Address)
	}
	for i := range res.Notifications {
		acts = append(acts, "notify:"+res.Notifications[i].Scheme)
	}
	if !res.ImplicitKeep && !res.ExplicitKeep && len(res.FileInto) == 0 && res.Reject == "" {
		acts = append(acts, "discard")
		out.Action = "drop"
	}
	out.SieveActions = acts
	return acts
}

func (s *simState) simulateInboxRules(st *objectstore.Store, lt localTarget, out *RecipientOutcome, details *[]map[string]any) {
	sim, err := st.SimulateInboxRules(s.msg.Raw, []string{lt.Canon, lt.Address}, s.now.Unix())
	if err != nil {
		*details = append(*details, map[string]any{"recipient": lt.Canon, "error": "simulation failed"})
		return
	}
	out.InboxRulesHit = sim.MatchedCount
	if sim.MatchedCount > 0 && sim.FinalFolder != "" && out.RuleMode != directory.SieveRuleModeSieveFirst {
		out.FinalFolder = sim.FinalFolder
	} else if sim.MatchedCount > 0 && sim.FinalFolder != "Inbox" && out.FinalFolder == "Inbox" {
		out.FinalFolder = sim.FinalFolder
	}
	if sim.Deleted {
		out.Action = "drop"
	}
	*details = append(*details, map[string]any{"recipient": lt.Canon, "rule_count": sim.RuleCount, "matched": sim.MatchedCount, "final_folder": sim.FinalFolder, "entries": sim.Entries})
}

type simMailboxLookup struct{ st *objectstore.Store }

func (l simMailboxLookup) MailboxExists(name string) (bool, error) {
	fid, ok, err := l.st.ResolveFolderPath(name)
	return ok && fid != 0 && err == nil, err
}

func (l simMailboxLookup) SpecialUseMailbox(attr string) (string, bool, error) {
	fid, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return "", false, nil
	}
	paths, err := l.st.FolderPaths()
	if err != nil {
		return "", false, err
	}
	for i := range paths {
		if paths[i].ID == fid {
			return paths[i].Path, true, nil
		}
	}
	return "", false, nil
}

func (l simMailboxLookup) HasSpecialUse(mailbox, attr string) (bool, error) {
	want, ok := objectstore.SpecialUseFolderID(attr)
	if !ok {
		return false, nil
	}
	got, found, err := l.st.ResolveFolderPath(mailbox)
	return err == nil && found && got == want, err
}

type simScriptLookup struct {
	st     *objectstore.Store
	dir    Directory
	domain string
}

func (l simScriptLookup) GetScript(isGlobal bool, name string) (string, bool, error) {
	if isGlobal {
		rec, ok, err := l.dir.ResolveSieveGlobalScript(l.domain, name)
		return rec.Script, ok, err
	}
	rec, err := l.st.GetSieveScript(name)
	if err != nil {
		return "", false, nil
	}
	return rec.Script, true, nil
}
