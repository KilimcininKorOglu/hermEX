package mta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/antispam"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/observability"
	"hermex/internal/smtp"
)

const (
	spamTrapMinTextLen  = 20
	spamTrapMaxTextSize = 256 * 1024
)

// SpamTrapStore defines the directory operations used by the MTA spam trap engine.
// *directory.SQLDirectory implements this interface directly.
type SpamTrapStore interface {
	GetSpamTrapSettings() (directory.SpamTrapSettings, error)
	LookupActiveSpamTrap(address string) (directory.SpamTrap, bool, error)
	RecordSpamTrapHit(hit directory.SpamTrapHit) (int64, error)
	HasRecentSpamTrapBodyHash(sha256Hex string, sinceUnix int64) (bool, error)
	CountRecentSpamTrapHitsByIP(ip string, sinceUnix int64) (int, error)
	CountRecentSpamTrapHitsBySenderDomain(senderDomain string, sinceUnix int64) (int, error)
	IsSpamTrapIPBlocked(ip string, nowUnix int64) (directory.SpamTrapBlockedIP, bool, error)
	UpsertSpamTrapBlockedIP(in directory.SpamTrapBlockedIP) error
	GetAntispamArtifact(kind string) ([]byte, directory.AntispamArtifactMeta, bool, error)
	SaveAntispamArtifact(kind string, body []byte, updatedAt int64) (directory.AntispamArtifactMeta, error)
	TryLock(ctx context.Context, name string) (func(), bool, error)
	SetSenderRule(pattern, action string) error
	ListSenderRules() ([]directory.SenderRule, error)
	IsLocalDomain(domain string) (bool, error)
	RecordAuditEvent(ev directory.AuditEvent) (int64, error)
	EmitWebhookEvent(ev directory.WebhookEvent)
	ListAlertTargets() ([]directory.AlertTarget, error)
	InsertAlertEvent(ev directory.AlertEvent) (int64, error)
}

type spamTrapConfig struct {
	store     SpamTrapStore
	scorer    *antispam.Scorer
	logger    *logging.Logger
	nodeID    int
	alertMail observability.MailSendFunc
}

var spamTrapCtx atomic.Pointer[spamTrapConfig]

// EnableSpamTraps installs the SMTP spam trap / honeypot runtime engine.
// Passing a nil store disables spam trap enforcement.
func EnableSpamTraps(store SpamTrapStore, scorer *antispam.Scorer, nodeID int, logger *logging.Logger) {
	if store == nil {
		spamTrapCtx.Store(nil)
		return
	}
	spamTrapCtx.Store(&spamTrapConfig{
		store:  store,
		scorer: scorer,
		nodeID: nodeID,
		logger: logger,
	})
}

func activeSpamTrapConfig() *spamTrapConfig {
	return spamTrapCtx.Load()
}

func (s *session) checkSpamTrapBlockedIP() error {
	cfg := activeSpamTrapConfig()
	if cfg == nil || s.authUser != "" {
		return nil
	}
	st, ok := loadEnabledSpamTrapSettings(cfg)
	if !ok {
		return nil
	}
	ip := remoteIPString(s.remoteAddr)
	if ip == "" || directory.IsSpamTrapIPExempt(ip, st.ExemptIPs) {
		return nil
	}
	return rejectIfSpamTrapIPBlocked(cfg, ip)
}

func loadEnabledSpamTrapSettings(cfg *spamTrapConfig) (directory.SpamTrapSettings, bool) {
	st, err := cfg.store.GetSpamTrapSettings()
	if err != nil {
		if cfg.logger != nil {
			logging.SettingsReadFailed(cfg.logger, "mta", "spam_trap_settings", "skipping spam trap IP check", err)
		}
		return directory.SpamTrapSettings{}, false
	}
	return st, st.Enabled
}

func rejectIfSpamTrapIPBlocked(cfg *spamTrapConfig, ip string) error {
	blk, blocked, err := cfg.store.IsSpamTrapIPBlocked(ip, time.Now().UTC().Unix())
	if err != nil {
		if cfg.logger != nil {
			cfg.logger.Warn(logging.MTA, "spam_trap.ip_check.fail", logging.Fields{"ip": ip, "err": err.Error()})
		}
		return nil
	}
	if !blocked {
		return nil
	}
	if cfg.logger != nil {
		cfg.logger.Warn(logging.MTA, "spam_trap.ip_rejected", logging.Fields{"ip": blk.IP, "reason": blk.Reason})
	}
	return &smtp.PermError{Message: "5.7.1 client IP blocked due to spam trap activity"}
}

func (s *session) matchSpamTrapRecipient(addr string) bool {
	cfg := activeSpamTrapConfig()
	if cfg == nil || s.authUser != "" {
		return false
	}
	st, err := cfg.store.GetSpamTrapSettings()
	if err != nil || !st.Enabled {
		return false
	}
	trap, found, err := cfg.store.LookupActiveSpamTrap(addr)
	if err != nil {
		if cfg.logger != nil {
			cfg.logger.Warn(logging.MTA, "spam_trap.lookup.fail", logging.Fields{"address": addr, "err": err.Error()})
		}
		return false
	}
	if !found {
		return false
	}
	for i := range s.spamTraps {
		if s.spamTraps[i].ID == trap.ID {
			return true
		}
	}
	s.spamTraps = append(s.spamTraps, trap)
	return true
}

type spamTrapContext struct {
	cfg          *spamTrapConfig
	settings     directory.SpamTrapSettings
	now          int64
	ip           string
	mailFrom     string
	senderDomain string
	subject      string
	messageID    string
	bodySHA256   string
	messageSize  int
	mixed        bool
	bayesTrained bool
	bayesSkip    string
	ipBlocked    bool
	domBlocked   bool
	blockPattern string
}

func (s *session) hasRealTargets() bool {
	return len(s.targets) > 0 || len(s.relayTargets) > 0 || len(s.forwards) > 0 || len(s.inboundVirtual) > 0 || s.matrixDropped || len(s.moderatedLists) > 0
}

func (s *session) handleSpamTrapData(raw []byte, received time.Time) (shortCircuit bool, retErr error) {
	cfg := activeSpamTrapConfig()
	if cfg == nil || len(s.spamTraps) == 0 {
		return false, nil
	}
	st, err := cfg.store.GetSpamTrapSettings()
	if err != nil || !st.Enabled {
		return false, nil
	}
	tc := buildSpamTrapContext(cfg, st, s, raw, received)
	trainBayesFromSpamTrap(tc, raw)
	applySpamTrapBlocks(tc)
	action := s.recordAndAlertSpamTraps(tc, received)
	if tc.mixed && !st.DropMixedRecipients {
		s.spamTrapForced = true
		return false, nil
	}
	if action == directory.SpamTrapActionReject {
		return true, &smtp.PermError{Message: "5.7.1 message rejected by spam trap policy"}
	}
	return true, nil
}

func buildSpamTrapContext(cfg *spamTrapConfig, st directory.SpamTrapSettings, s *session, raw []byte, received time.Time) *spamTrapContext {
	sum := sha256.Sum256(raw)
	mailFrom := strings.ToLower(strings.TrimSpace(s.from))
	subj, msgID := extractTrapHeaders(raw)
	return &spamTrapContext{
		cfg:          cfg,
		settings:     st,
		now:          received.UTC().Unix(),
		ip:           remoteIPString(s.remoteAddr),
		mailFrom:     mailFrom,
		senderDomain: addrDomain(mailFrom),
		subject:      subj,
		messageID:    msgID,
		bodySHA256:   hex.EncodeToString(sum[:]),
		messageSize:  len(raw),
		mixed:        s.hasRealTargets(),
	}
}

func extractTrapHeaders(raw []byte) (subject, messageID string) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(msg.Header.Get("Subject")), strings.TrimSpace(msg.Header.Get("Message-ID"))
}

func trainBayesFromSpamTrap(tc *spamTrapContext, raw []byte) {
	if !tc.settings.AutoTrainBayes {
		tc.bayesSkip = "disabled"
		observability.RecordSpamTrapBayes("disabled")
		return
	}
	text := strings.TrimSpace(antispam.MessageText(raw))
	if len(text) < spamTrapMinTextLen {
		tc.bayesSkip = "too_short"
		observability.RecordSpamTrapBayes("short")
		return
	}
	if len(text) > spamTrapMaxTextSize {
		text = text[:spamTrapMaxTextSize]
	}
	if skipped := isBayesDuplicate(tc); skipped != "" {
		tc.bayesSkip = skipped
		observability.RecordSpamTrapBayes("dedup")
		return
	}
	if err := commitBayesSpamSample(tc, text); err != nil {
		tc.bayesSkip = "error"
		if err.Error() == "lock_busy" {
			tc.bayesSkip = "lock_busy"
		}
		observability.RecordSpamTrapBayes("error")
		if tc.cfg.logger != nil {
			tc.cfg.logger.Warn(logging.MTA, "spam_trap.bayes.fail", logging.Fields{"err": err.Error()})
		}
		return
	}
	tc.bayesTrained = true
	observability.RecordSpamTrapBayes("trained")
}

func isBayesDuplicate(tc *spamTrapContext) string {
	if tc.settings.BayesDedupHours <= 0 {
		return ""
	}
	since := tc.now - int64(tc.settings.BayesDedupHours)*3600
	dup, err := tc.cfg.store.HasRecentSpamTrapBodyHash(tc.bodySHA256, since)
	if err == nil && dup {
		return "duplicate"
	}
	return ""
}

func commitBayesSpamSample(tc *spamTrapContext, text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	release, ok, err := tc.cfg.store.TryLock(ctx, directory.LockBayesUpdate)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("lock_busy")
	}
	defer release()
	model := loadCurrentBayesModel(tc.cfg.store)
	weight := max(tc.settings.BayesWeight, 1)
	for range weight {
		model.Train(text, true)
	}
	var buf bytes.Buffer
	if err := model.Save(&buf); err != nil {
		return err
	}
	if _, err := tc.cfg.store.SaveAntispamArtifact(directory.AntispamArtifactBayesModel, buf.Bytes(), tc.now); err != nil {
		return err
	}
	if tc.cfg.scorer != nil {
		tc.cfg.scorer.SetModel(model)
	}
	return nil
}

func loadCurrentBayesModel(store SpamTrapStore) *antispam.BayesModel {
	raw, meta, found, err := store.GetAntispamArtifact(directory.AntispamArtifactBayesModel)
	if err == nil && found && meta.SHA256 != "" && len(raw) > 0 {
		if m, parseErr := antispam.LoadBayesModel(bytes.NewReader(raw)); parseErr == nil && m != nil {
			return m
		}
	}
	return antispam.NewBayesModel()
}

func applySpamTrapBlocks(tc *spamTrapContext) {
	since := tc.now - int64(tc.settings.BlockWindowMinutes)*60
	maybeBlockTrapIP(tc, since)
	maybeBlockTrapDomain(tc, since)
}

func maybeBlockTrapIP(tc *spamTrapContext, since int64) {
	if !tc.settings.AutoBlockIP || tc.ip == "" || directory.IsSpamTrapIPExempt(tc.ip, tc.settings.ExemptIPs) {
		return
	}
	cnt, err := tc.cfg.store.CountRecentSpamTrapHitsByIP(tc.ip, since)
	if err != nil || cnt+1 < tc.settings.BlockIPThreshold {
		return
	}
	expiresAt := tc.now + int64(tc.settings.BlockIPTTLHours)*3600
	err = tc.cfg.store.UpsertSpamTrapBlockedIP(directory.SpamTrapBlockedIP{
		IP: tc.ip, Reason: "auto-blocked by spam trap hit",
		HitCount: cnt + 1, FirstHitAt: tc.now, LastHitAt: tc.now,
		ExpiresAt: expiresAt, CreatedBy: "spam_trap",
	})
	if err != nil {
		if tc.cfg.logger != nil {
			tc.cfg.logger.Warn(logging.MTA, "spam_trap.block_ip.fail", logging.Fields{"ip": tc.ip, "err": err.Error()})
		}
		return
	}
	tc.ipBlocked = true
	observability.RecordSpamTrapBlock("ip")
}

func maybeBlockTrapDomain(tc *spamTrapContext, since int64) {
	if !shouldAttemptDomainBlock(tc) {
		return
	}
	cnt, err := tc.cfg.store.CountRecentSpamTrapHitsBySenderDomain(tc.senderDomain, since)
	if err != nil || cnt+1 < tc.settings.BlockDomainThreshold {
		return
	}
	pattern, kind := resolveSpamTrapBlockPattern(tc)
	if pattern == "" {
		return
	}
	if err := tc.cfg.store.SetSenderRule(pattern, directory.SenderBlock); err != nil {
		logSpamTrapDomainBlockFail(tc.cfg, pattern, err)
		return
	}
	tc.domBlocked = true
	tc.blockPattern = pattern
	observability.RecordSpamTrapBlock(kind)
	refreshLocalScorerAccess(tc)
}

func shouldAttemptDomainBlock(tc *spamTrapContext) bool {
	if !tc.settings.AutoBlockDomain || tc.senderDomain == "" {
		return false
	}
	if directory.IsSpamTrapDomainExempt(tc.senderDomain, tc.settings.ExemptDomains) {
		return false
	}
	local, err := tc.cfg.store.IsLocalDomain(tc.senderDomain)
	return err == nil && !local
}

func logSpamTrapDomainBlockFail(tc *spamTrapConfig, pattern string, err error) {
	if tc != nil && tc.logger != nil {
		tc.logger.Warn(logging.MTA, "spam_trap.block_domain.fail", logging.Fields{"pattern": pattern, "err": err.Error()})
	}
}

func resolveSpamTrapBlockPattern(tc *spamTrapContext) (pattern, kind string) {
	if tc.settings.ProtectFreeProviders && directory.IsSpamTrapFreeProvider(tc.senderDomain) {
		if tc.mailFrom == "" || !strings.Contains(tc.mailFrom, "@") {
			return "", ""
		}
		return tc.mailFrom, "sender"
	}
	return tc.senderDomain, "domain"
}

func refreshLocalScorerAccess(tc *spamTrapContext) {
	if tc.cfg.scorer == nil {
		return
	}
	rules, err := tc.cfg.store.ListSenderRules()
	if err != nil {
		return
	}
	m := make(map[string]string, len(rules))
	for i := range rules {
		m[rules[i].Pattern] = rules[i].Action
	}
	tc.cfg.scorer.SetAccess(antispam.NewAccessList(m))
}

func (s *session) recordAndAlertSpamTraps(tc *spamTrapContext, received time.Time) string {
	effectiveAction := tc.settings.DefaultSMTPAction
	for i := range s.spamTraps {
		trap := s.spamTraps[i]
		act := trap.SMTPAction
		if act == "" {
			act = tc.settings.DefaultSMTPAction
		}
		if act == directory.SpamTrapActionReject {
			effectiveAction = directory.SpamTrapActionReject
		}
		observability.RecordSpamTrapHit(trap.TrapType, act)
		persistSingleTrapHit(tc, trap, act)
		emitTrapSignals(tc, trap, act)
		traceSpamTrapEvent(s.traceIDs, trap, act, tc, received)
	}
	dispatchTrapAlerts(tc, s.spamTraps[0])
	return effectiveAction
}

func persistSingleTrapHit(tc *spamTrapContext, trap directory.SpamTrap, act string) {
	hit := directory.SpamTrapHit{
		TrapID: trap.ID, DomainID: trap.DomainID, TrapAddress: trap.Address, TrapType: trap.TrapType,
		RemoteIP: tc.ip, MailFrom: tc.mailFrom, SenderDomain: tc.senderDomain,
		Subject: tc.subject, MessageID: tc.messageID, BodySHA256: tc.bodySHA256,
		MessageSize: tc.messageSize, SMTPAction: act,
		BayesTrained: tc.bayesTrained, BayesSkippedReason: tc.bayesSkip,
		IPBlocked: tc.ipBlocked, DomainBlocked: tc.domBlocked, BlockedPattern: tc.blockPattern,
		MixedRecipients: tc.mixed, OccurredAt: tc.now,
	}
	if _, err := tc.cfg.store.RecordSpamTrapHit(hit); err != nil && tc.cfg.logger != nil {
		tc.cfg.logger.Warn(logging.MTA, "spam_trap.hit_record.fail", logging.Fields{"trap": trap.Address, "err": err.Error()})
	}
}

func emitTrapSignals(tc *spamTrapContext, trap directory.SpamTrap, act string) {
	detailsBytes, mErr := json.Marshal(map[string]any{
		"trap_type": trap.TrapType, "mail_from": tc.mailFrom, "sender_domain": tc.senderDomain,
		"action": act, "bayes_trained": tc.bayesTrained, "bayes_skipped_reason": tc.bayesSkip,
		"ip_blocked": tc.ipBlocked, "domain_blocked": tc.domBlocked, "blocked_pattern": tc.blockPattern,
		"mixed_recipients": tc.mixed,
	})
	details := "{}"
	if mErr == nil {
		details = string(detailsBytes)
	}
	if _, err := tc.cfg.store.RecordAuditEvent(directory.AuditEvent{
		OccurredAt: tc.now, Source: directory.AuditSourceMTA, Category: "security",
		Action: "security.spam_trap.hit", Outcome: directory.AuditOutcomeDenied,
		Actor: "smtp", ActorType: directory.AuditActorSystem, RemoteIP: tc.ip,
		TargetType: "spam_trap", Target: trap.Address, DomainID: trap.DomainID, DetailsJSON: details,
	}); err != nil && tc.cfg.logger != nil {
		tc.cfg.logger.Warn(logging.MTA, "spam_trap.audit.fail", logging.Fields{"trap": trap.Address, "err": err.Error()})
	}
	tc.cfg.store.EmitWebhookEvent(directory.WebhookEvent{
		EventType: directory.WebhookEventSecuritySpamTrapHit, DomainID: trap.DomainID,
		DomainName: trap.DomainName, Actor: "mta", OccurredAt: tc.now * 1000,
		Data: map[string]any{"trap": trap.Address, "trap_type": trap.TrapType, "remote_ip": tc.ip, "mail_from": tc.mailFrom, "bayes_trained": tc.bayesTrained},
	})
	if tc.ipBlocked || tc.domBlocked {
		emitTrapBlockedSignals(tc, trap)
	}
}

func emitTrapBlockedSignals(tc *spamTrapContext, trap directory.SpamTrap) {
	detailsBytes, mErr := json.Marshal(map[string]any{
		"ip": tc.ip, "ip_blocked": tc.ipBlocked,
		"domain_blocked": tc.domBlocked, "blocked_pattern": tc.blockPattern,
	})
	details := "{}"
	if mErr == nil {
		details = string(detailsBytes)
	}
	if _, err := tc.cfg.store.RecordAuditEvent(directory.AuditEvent{
		OccurredAt: tc.now, Source: directory.AuditSourceMTA, Category: "security",
		Action: "security.spam_trap.sender_blocked", Outcome: directory.AuditOutcomeDenied,
		Actor: "smtp", ActorType: directory.AuditActorSystem, RemoteIP: tc.ip,
		TargetType: "sender", Target: firstNonEmpty(tc.blockPattern, tc.ip), DomainID: trap.DomainID, DetailsJSON: details,
	}); err != nil && tc.cfg.logger != nil {
		tc.cfg.logger.Warn(logging.MTA, "spam_trap.block_audit.fail", logging.Fields{"err": err.Error()})
	}
	tc.cfg.store.EmitWebhookEvent(directory.WebhookEvent{
		EventType: directory.WebhookEventSecuritySpamTrapBlocked, DomainID: trap.DomainID,
		DomainName: trap.DomainName, Actor: "mta", OccurredAt: tc.now * 1000,
		Data: map[string]any{"trap": trap.Address, "remote_ip": tc.ip, "ip_blocked": tc.ipBlocked, "domain_blocked": tc.domBlocked, "blocked_pattern": tc.blockPattern},
	})
}

func firstNonEmpty(vals ...string) string {
	for i := range vals {
		if vals[i] != "" {
			return vals[i]
		}
	}
	return ""
}

func dispatchTrapAlerts(tc *spamTrapContext, trap directory.SpamTrap) {
	if len(tc.settings.AlertTargetIDs) == 0 {
		return
	}
	all, err := tc.cfg.store.ListAlertTargets()
	if err != nil {
		return
	}
	allow := map[int64]bool{}
	for i := range tc.settings.AlertTargetIDs {
		allow[tc.settings.AlertTargetIDs[i]] = true
	}
	summary := fmt.Sprintf("spam trap %s hit by ip=%s from=%s bayes_trained=%t ip_blocked=%t domain_blocked=%t",
		trap.Address, tc.ip, tc.mailFrom, tc.bayesTrained, tc.ipBlocked, tc.domBlocked)
	payload := observability.AlertPayload{
		Event: "spam_trap.hit", Status: "firing", RuleName: "spam_trap_hit",
		Metric: "spam_trap_hits_total", Operator: "gte", Value: 1, Threshold: 1,
		Severity: "high", Summary: summary, OccurredAt: tc.now, NodeID: tc.cfg.nodeID,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range all {
		t := all[i]
		if !t.Enabled || !allow[t.ID] {
			continue
		}
		dErr := observability.DispatchTarget(ctx, t, payload, tc.cfg.alertMail)
		ev := directory.AlertEvent{
			RuleName: "spam_trap_hit", Metric: "spam_trap_hits_total", Severity: "high", Status: "firing",
			Value: 1, Threshold: 1, Summary: summary, TargetID: t.ID, TargetName: t.Name,
			DeliveryOK: dErr == nil, OccurredAt: tc.now,
		}
		if dErr != nil {
			ev.DeliveryError = dErr.Error()
		}
		if _, iErr := tc.cfg.store.InsertAlertEvent(ev); iErr != nil && tc.cfg.logger != nil {
			tc.cfg.logger.Warn(logging.MTA, "spam_trap.alert_event.fail", logging.Fields{"target": t.Name, "err": iErr.Error()})
		}
	}
}

func traceSpamTrapEvent(traceIDs map[string]string, trap directory.SpamTrap, act string, tc *spamTrapContext, when time.Time) {
	status := directory.TraceStatusQuarantined
	if act == directory.SpamTrapActionReject {
		status = directory.TraceStatusRejected
	}
	appendTraceMap(traceIDs, []string{trap.Address}, directory.MessageTraceEvent{
		Stage:      "spam_trap",
		Status:     status,
		RemoteIP:   tc.ip,
		Summary:    fmt.Sprintf("trap=%s type=%s action=%s bayes=%t", trap.Address, trap.TrapType, act, tc.bayesTrained),
		OccurredAt: when.UTC().Unix(),
		DetailsJSON: encodeTraceDetails(map[string]any{
			"trap_type": trap.TrapType, "action": act, "bayes_trained": tc.bayesTrained,
			"ip_blocked": tc.ipBlocked, "domain_blocked": tc.domBlocked, "blocked_pattern": tc.blockPattern,
		}),
	}, directory.MessageTracePatch{Status: &status})
}

func forceSpamTrapVerdict(sc *scoring) {
	sc.scored = true
	sc.verdict.Spam = true
	sc.verdict.AccessMatched = true
	sc.verdict.AccessAction = antispam.AccessBlock
	sc.verdict.Reasons = append(sc.verdict.Reasons, "SPAM_TRAP_RECIPIENT")
	sc.raw = antispam.Tag(sc.original, sc.verdict)
	sc.folder = int64(mapi.PrivateFIDJunk)
}
