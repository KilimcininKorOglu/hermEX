package mta

import (
	"bytes"
	"fmt"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/journal"
	"hermex/internal/logging"
	"hermex/internal/relay"
	"hermex/internal/smtp"
	"hermex/internal/transportrule"
)

// TransportRuleRejectedError is returned by submission paths when a transport
// rule blocks every recipient of a message. It implements TerminalDelivery so
// scheduled-send sweeps drop the message rather than retrying.
type TransportRuleRejectedError struct {
	RuleName string
	Reason   string
}

func (e *TransportRuleRejectedError) Error() string {
	if e.Reason != "" {
		return "5.7.1 " + e.Reason
	}
	return fmt.Sprintf("5.7.1 rejected by transport rule %q", e.RuleName)
}

// TerminalDelivery reports true so send-later drops permanently blocked mail.
func (*TransportRuleRejectedError) TerminalDelivery() bool { return true }

// Is lets callers match *TransportRuleRejectedError against ErrTransportRuleRejected.
func (*TransportRuleRejectedError) Is(target error) bool {
	return target == ErrTransportRuleRejected
}

// ErrTransportRuleRejected is a sentinel matching *TransportRuleRejectedError.
var ErrTransportRuleRejected error = &TransportRuleRejectedError{Reason: "rejected by transport rule"}

// TransportRuleDirectory defines the directory operations used by MTA transport
// rule evaluation and moderation queue management.
type TransportRuleDirectory interface {
	ListActiveTransportRules() ([]directory.TransportRule, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	DomainOrgAdminEmails(domainID int64) ([]string, error)
	SenderProfile(email string) (map[string]string, error)
	EnqueueModeration(directory.ModerationEntry) (int64, error)
	GetModerationSettings() (directory.ModerationSettings, bool, error)
	GetModeration(id int64) (directory.ModerationRecord, bool, error)
	DecideModeration(id int64, expectedStatus, newStatus, actor, reason string, decidedAt int64) (bool, error)
	ListExpiredModeration(now int64, limit int) ([]directory.ModerationRecord, error)
}

type transportRuleConfig struct {
	dir      TransportRuleDirectory
	modPath  func(int64) string
	hostname string
	logger   *logging.Logger
}

var trCtx atomic.Pointer[transportRuleConfig]

// EnableTransportRules installs the package-level transport rule engine across
// mail delivery and submission paths. A nil dir or modPath disables evaluation.
func EnableTransportRules(dir TransportRuleDirectory, modPath func(int64) string, hostname string, logger *logging.Logger) {
	if dir == nil || modPath == nil {
		trCtx.Store(nil)
		return
	}
	trCtx.Store(&transportRuleConfig{
		dir:      dir,
		modPath:  modPath,
		hostname: hostname,
		logger:   logger,
	})
}

type dirDomainResolver struct {
	dir TransportRuleDirectory
}

func (r dirDomainResolver) ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error) {
	return r.dir.DomainScope(domain)
}

func evaluateMessageRules(cfg *transportRuleConfig, sender, authUser string, recipients []string, raw []byte) (transportrule.EvalResult, bool, error) {
	if cfg == nil || len(recipients) == 0 {
		return transportrule.EvalResult{}, false, nil
	}
	rules, err := cfg.dir.ListActiveTransportRules()
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "transport_rules", "transport rules skipped", err)
		return transportrule.EvalResult{}, false, nil
	}
	if len(rules) == 0 {
		return transportrule.EvalResult{}, false, nil
	}
	msg := transportrule.Extract(raw, transportrule.RulesNeedBody(rules))
	res, err := transportrule.Evaluate(rules, transportrule.EvalInput{
		Sender:     sender,
		Recipients: recipients,
		AuthUser:   authUser,
		Msg:        msg,
		Resolver:   dirDomainResolver{dir: cfg.dir},
	})
	if err != nil {
		logging.SettingsReadFailed(cfg.logger, "mta", "transport_rules_eval", "transport rule evaluation failed, failing open", err)
		return transportrule.EvalResult{}, false, nil
	}
	return res, true, nil
}

func prepareDeliveryRaw(baseRaw []byte, item transportrule.DeliveryItem) []byte {
	out := baseRaw
	if len(item.AddHeaders) > 0 {
		out = transportrule.ApplyHeaders(out, item.AddHeaders)
	}
	if item.IsRedirect || item.IsBCC {
		out = transportrule.StampLoopHeader(out, item.Target)
	}
	return out
}

// ApplyFetchedTransportRules enforces inbound transport rules on mail retrieved
// by fetchmail. It returns the possibly header-modified message and handled=true
// when fetchmail must skip local INBOX delivery (blocked, dropped, moderated, or
// solely redirected away).
func ApplyFetchedTransportRules(accounts directory.Accounts, mailbox string, raw []byte, when time.Time) ([]byte, bool) {
	cleanRaw := dlp.StripUntrustedDLPHeaders(journal.StripUntrustedJournalHeaders(transportrule.StripInternalHeaders(raw)))
	sender := fetchedHeaderFrom(cleanRaw)
	cfg := trCtx.Load()
	if cfg == nil {
		journalFetched(accounts, sender, []string{mailbox}, cleanRaw, when)
		return cleanRaw, false
	}
	res, active, err := evaluateMessageRules(cfg, sender, "", []string{mailbox}, cleanRaw)
	if err != nil || !active {
		journalFetched(accounts, sender, []string{mailbox}, cleanRaw, when)
		return cleanRaw, false
	}
	if len(res.Blocked) > 0 {
		logRuleAction(cfg.logger, "trule.blocked", sender, mailbox, res.Blocked[0].RuleName)
		return cleanRaw, true
	}
	if len(res.Dropped) > 0 {
		logRuleAction(cfg.logger, "trule.dropped", sender, mailbox, res.Dropped[0].RuleName)
		return cleanRaw, true
	}
	if len(res.Moderated) > 0 {
		if mErr := holdModerationBatches(cfg, accounts, nil, "", "", cleanRaw, res.Moderated, when); mErr != nil {
			logPassFailure("trule-fetch-moderate", mailbox, nil, mErr)
			return cleanRaw, false
		}
		return cleanRaw, true
	}
	kept, handled := dispatchFetchedDeliveries(cfg, accounts, sender, mailbox, cleanRaw, res.Deliveries, when)
	journalFetchedTargets(accounts, sender, res.Deliveries, cleanRaw, when)
	return kept, handled
}

func journalFetchedTargets(accounts directory.Accounts, sender string, items []transportrule.DeliveryItem, raw []byte, when time.Time) {
	if len(items) == 0 {
		return
	}
	addrs := make([]string, 0, len(items))
	for i := range items {
		addrs = append(addrs, items[i].Target)
	}
	journalFetched(accounts, sender, addrs, raw, when)
}

func dispatchFetchedDeliveries(cfg *transportRuleConfig, accounts directory.Accounts, sender, mailbox string, raw []byte, items []transportrule.DeliveryItem, when time.Time) ([]byte, bool) {
	kept := raw
	keepLocal := false
	profile := profileForDeliveries(cfg.dir, cfg.logger, sender, items)
	for i := range items {
		item := items[i]
		dRes := transportrule.ApplyDisclaimers(raw, sender, profile, item.Disclaimers)
		if dRes.Outcome == transportrule.DisclaimerRejected {
			logRuleAction(cfg.logger, "trule.blocked", sender, item.Target, dRes.RuleName)
			continue
		}
		itemRaw := prepareDeliveryRaw(dRes.Raw, item)
		if strings.EqualFold(item.Target, mailbox) && !item.IsRedirect && !item.IsBCC {
			kept = itemRaw
			keepLocal = true
			continue
		}
		if mboxPath, isLocal := accounts.Resolve(item.Target); isLocal && mboxPath != "" {
			if unres, dErr := DeliverRetrieved(accounts, item.Target, itemRaw, when); dErr != nil || len(unres) > 0 {
				logPassFailure("trule-fetch-deliver", item.Target, logging.Fields{"unresolved": len(unres)}, dErr)
			}
		}
	}
	return kept, !keepLocal
}

func fetchedHeaderFrom(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	addr, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr.Address))
}

type sessionRcptMeta struct {
	localPath string
	catchAll  bool
	notify    string
	orcpt     string
	fwdDomain string
}

func (s *session) collectSessionRecipients() ([]string, map[string]sessionRcptMeta) {
	meta := make(map[string]sessionRcptMeta)
	var list []string
	add := func(addr string, m sessionRcptMeta) {
		low := strings.ToLower(strings.TrimSpace(addr))
		if low == "" {
			return
		}
		if prev, exists := meta[low]; !exists || prev.localPath == "" {
			meta[low] = m
			if !exists {
				list = append(list, low)
			}
		}
	}
	for i := range s.targets {
		t := s.targets[i]
		add(t.addr, sessionRcptMeta{localPath: t.path, catchAll: t.catchAll})
	}
	for i := range s.relayTargets {
		r := s.relayTargets[i]
		add(r.Addr, sessionRcptMeta{notify: r.Notify, orcpt: r.ORCPT})
	}
	for i := range s.forwards {
		fg := s.forwards[i]
		for j := range fg.rcpts {
			r := fg.rcpts[j]
			add(r.Addr, sessionRcptMeta{notify: r.Notify, orcpt: r.ORCPT, fwdDomain: fg.domain})
		}
	}
	return list, meta
}

func (s *session) applySessionTransportRules(sc scoring, received time.Time) (bool, error) {
	cfg := trCtx.Load()
	if cfg == nil {
		return false, nil
	}
	if s.authUser == "" {
		sc.raw = transportrule.StripInternalHeaders(sc.raw)
		sc.original = transportrule.StripInternalHeaders(sc.original)
	}
	rcpts, meta := s.collectSessionRecipients()
	res, active, err := evaluateMessageRules(cfg, s.from, s.authUser, rcpts, sc.original)
	if err != nil || !active {
		return false, nil
	}
	profile := profileForDeliveries(cfg.dir, cfg.logger, s.from, res.Deliveries)
	sigBases := sliceOfSame(sc.original, len(res.Deliveries))
	if s.authUser != "" {
		var sigBlocked []transportrule.BlockedItem
		res.Deliveries, sigBases, sigBlocked = applyCentralSigPerDeliveryItem(s.accounts, s.from, sc.original, res.Deliveries, received)
		res.Blocked = append(res.Blocked, sigBlocked...)
	}
	deliveries, rendered, discBlocked := resolveDeliveryDisclaimersWithBases(s.from, profile, sigBases, res.Deliveries)
	res.Deliveries = deliveries
	res.Blocked = append(res.Blocked, discBlocked...)
	traceTransportOutcome(s.traceIDs, res, received)
	if allBlockedResult(res) {
		logRuleAction(cfg.logger, "trule.blocked", s.from, res.Blocked[0].Recipient, res.Blocked[0].RuleName)
		return true, &smtp.PermError{Message: "5.7.1 " + res.Blocked[0].Reason}
	}
	if err := holdModerationBatches(cfg, s.accounts, s.spool, s.from, s.authUser, sc.original, res.Moderated, received); err != nil {
		return true, &smtp.TempError{Message: "4.3.0 temporary moderation failure, please retry later"}
	}
	s.emitSessionPartialBlockDSNs(cfg, meta, res.Blocked, received)
	if err := s.deliverSessionRuleItems(sc, meta, res.Deliveries, rendered, profile, received); err != nil {
		return true, err
	}
	s.journalSessionRuleItems(sc.original, res.Deliveries, received)
	logDroppedRecipients(cfg.logger, s.from, res.Dropped)
	return true, nil
}

func allBlockedResult(res transportrule.EvalResult) bool {
	return len(res.Deliveries) == 0 && len(res.Moderated) == 0 && len(res.Dropped) == 0 && len(res.Blocked) > 0
}

func (s *session) emitSessionPartialBlockDSNs(cfg *transportRuleConfig, meta map[string]sessionRcptMeta, blocked []transportrule.BlockedItem, when time.Time) {
	if s.from == "" {
		return
	}
	for i := range blocked {
		b := blocked[i]
		logRuleAction(cfg.logger, "trule.blocked", s.from, b.Recipient, b.RuleName)
		m := meta[strings.ToLower(b.Recipient)]
		if !NotifyFailureWanted(m.notify) {
			continue
		}
		emitPolicyRejectDSN(s.accounts, s.spool, cfg.hostname, s.from, b.Recipient, "5.7.1 "+b.Reason, when)
	}
}

func (s *session) deliverSessionRuleItems(sc scoring, meta map[string]sessionRcptMeta, items []transportrule.DeliveryItem, rendered [][]byte, profile map[string]string, received time.Time) error {
	for i := range items {
		if err := s.deliverOneSessionRuleItem(sc, meta, items[i], rendered[i], profile, received); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) deliverOneSessionRuleItem(sc scoring, meta map[string]sessionRcptMeta, item transportrule.DeliveryItem, baseRendered []byte, profile map[string]string, received time.Time) error {
	m := meta[strings.ToLower(item.OrigRecipient)]
	if t, isLocal := resolveDeliveryTarget(s.accounts, item.Target); isLocal {
		return s.deliverOneLocalSessionRuleItem(sc, m, t, item, baseRendered, profile, received)
	}
	return s.spoolSessionExternalRuleItem(m, item, baseRendered, received)
}

func (s *session) deliverOneLocalSessionRuleItem(sc scoring, m sessionRcptMeta, t target, item transportrule.DeliveryItem, baseRendered []byte, profile map[string]string, received time.Time) error {
	base, folder := s.sessionLocalCopy(item, m, t.path, sc)
	localDiscBase := baseRendered
	if !bytes.Equal(base, sc.original) && len(item.Disclaimers) > 0 {
		localDiscBase = transportrule.ApplyDisclaimers(base, s.from, profile, item.Disclaimers).Raw
	}
	itemRaw := markDeliveryHeaders(target{addr: item.Target, catchAll: m.catchAll && !item.IsRedirect && !item.IsBCC}, prepareDeliveryRaw(localDiscBase, item))
	itemRaw, irmErr := applyItemIRMTemplate(s.accounts, s.from, item, itemRaw, received)
	if irmErr != nil {
		logIRMExternalBlocked(s.from, item.Target, item.IRMTemplateID)
		return nil
	}
	itemRaw, sensErr := applySensitivityForRuleItem(s.accounts, s.from, item.Target, item.SensitivityLabelID, item.RequireEncryption, itemRaw, received)
	if sensErr != nil {
		logIRMExternalBlocked(s.from, item.Target, item.SensitivityLabelID)
		return nil
	}
	itemRaw, folder, becSkip := applyBECOverrideMap(s.becOverrides, item.OrigRecipient, itemRaw, folder, s.from)
	if becSkip {
		return nil
	}
	if t.remote {
		return s.flushSingleRemoteRuleItem(t, itemRaw, folder, received)
	}
	if err := deliver(s.accounts, s.from, item.Target, t.path, itemRaw, received, folder); err != nil {
		s.logDeliveryFailure(t, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	s.emitSingleRuleSuccessDSN(item, m, received)
	return nil
}

func (s *session) flushSingleRemoteRuleItem(t target, itemRaw []byte, folder int64, received time.Time) error {
	batches := map[int][]DeliverItem{}
	appendRemoteBatch(batches, t, itemRaw, nil, folder)
	if err := flushRemoteBatches(batches, s.from, received); err != nil {
		s.logDeliveryFailure(t, err)
		return &smtp.TempError{Message: "4.3.0 could not deliver the message, please retry later"}
	}
	return nil
}

func logIRMExternalBlocked(from, rcpt, tplID string) {
	if cfg := trCtx.Load(); cfg != nil {
		logRuleAction(cfg.logger, "irm.external_blocked", from, rcpt, tplID)
	}
}

func (s *session) emitSingleRuleSuccessDSN(item transportrule.DeliveryItem, m sessionRcptMeta, when time.Time) {
	if s.from == "" || item.IsRedirect || item.IsBCC || !NotifySuccessWanted(m.notify) {
		return
	}
	report, err := SuccessDSN(s.authservID, s.from, item.OrigRecipient, "recipient accepted and delivered locally", s.envid, m.orcpt, when)
	if err != nil {
		logPassFailure("rule-success-dsn", s.from, logging.Fields{"recipient": item.OrigRecipient}, err)
		return
	}
	prio := ResolveOutboundPriority(s.from, s.authUser != "", s.mtPriority, s.mtPrioritySet, item.MTPriority, nil)
	if err := EmitDSNReportWithPriority(s.accounts, s.spool, s.from, report, when, prio); err != nil {
		logPassFailure("rule-success-dsn-deliver", s.from, logging.Fields{"recipient": item.OrigRecipient}, err)
	}
}

func (s *session) sessionLocalCopy(item transportrule.DeliveryItem, m sessionRcptMeta, path string, sc scoring) ([]byte, int64) {
	if !item.IsRedirect && !item.IsBCC {
		return s.recipientFiling(target{addr: item.Target, path: path, catchAll: m.catchAll}, sc)
	}
	return sc.raw, sc.folder
}

func (s *session) spoolSessionExternalRuleItem(m sessionRcptMeta, item transportrule.DeliveryItem, baseRaw []byte, received time.Time) error {
	if s.spool == nil {
		return nil
	}
	itemRaw := prepareDeliveryRaw(baseRaw, item)
	itemRaw, irmErr := applyItemIRMTemplate(s.accounts, s.from, item, itemRaw, received)
	if irmErr != nil {
		logIRMExternalBlocked(s.from, item.Target, item.IRMTemplateID)
		return nil
	}
	itemRaw, sensErr := applySensitivityForRuleItem(s.accounts, s.from, item.Target, item.SensitivityLabelID, item.RequireEncryption, itemRaw, received)
	if sensErr != nil {
		logIRMExternalBlocked(s.from, item.Target, item.SensitivityLabelID)
		return nil
	}
	rcpt := relay.DSNRecipient{Addr: item.Target, Notify: m.notify, ORCPT: m.orcpt}
	prio := ResolveOutboundPriority(s.from, s.authUser != "", s.mtPriority, s.mtPrioritySet, item.MTPriority, itemRaw)
	opts := relay.EnqueueOptions{RequireTLS: s.requireTLS, MTPriority: prio}
	if s.authUser != "" {
		return s.spool.EnqueueDSNWithOptions(s.from, s.ret, s.envid, []relay.DSNRecipient{rcpt}, itemRaw, received, opts)
	}
	fwdDom := m.fwdDomain
	if fwdDom == "" {
		fwdDom = domainPart(item.OrigRecipient)
	}
	from := s.forwarding.ReversePath(s.from, fwdDom, received)
	sealed := s.forwarding.Seal(itemRaw, fwdDom, received)
	return s.spool.EnqueueForwardWithOptions(from, s.ret, s.envid, []relay.DSNRecipient{rcpt}, sealed, received, opts)
}

func applySubmissionTransportRulesWithTrace(accounts directory.Accounts, spool *relay.Spool, from, envelope string, leaves, refused []string, expanded, forwarded map[string]string, raw []byte, received time.Time, traceIDs map[string]string) (handled bool, res deliverResult, err error) {
	cfg := trCtx.Load()
	if cfg == nil {
		return false, deliverResult{}, nil
	}
	evalRes, active, evalErr := evaluateMessageRules(cfg, from, from, leaves, raw)
	if evalErr != nil || !active {
		return false, deliverResult{}, nil
	}
	profile := profileForDeliveries(cfg.dir, cfg.logger, from, evalRes.Deliveries)
	sigItems, sigBases, sigBlocked := applyCentralSigPerDeliveryItem(accounts, from, raw, evalRes.Deliveries, received)
	evalRes.Deliveries = sigItems
	evalRes.Blocked = append(evalRes.Blocked, sigBlocked...)
	deliveries, rendered, discBlocked := resolveDeliveryDisclaimersWithBases(from, profile, sigBases, evalRes.Deliveries)
	evalRes.Deliveries = deliveries
	evalRes.Blocked = append(evalRes.Blocked, discBlocked...)
	traceTransportOutcome(traceIDs, evalRes, received)
	if allBlockedResult(evalRes) {
		logRuleAction(cfg.logger, "trule.blocked", from, evalRes.Blocked[0].Recipient, evalRes.Blocked[0].RuleName)
		return true, deliverResult{unresolved: append(leaves, refused...)}, &TransportRuleRejectedError{
			RuleName: evalRes.Blocked[0].RuleName,
			Reason:   evalRes.Blocked[0].Reason,
		}
	}
	if err := holdModerationBatches(cfg, accounts, spool, from, from, raw, evalRes.Moderated, received); err != nil {
		return true, deliverResult{unresolved: append(leaves, refused...)}, err
	}
	emitSubmissionBlockDSNs(cfg, accounts, spool, envelope, evalRes.Blocked, received)
	logDroppedRecipients(cfg.logger, from, evalRes.Dropped)
	unresolved, lastLocal, dErr := deliverSubmissionRuleItems(accounts, spool, from, envelope, evalRes.Deliveries, rendered, received)
	if dErr != nil {
		return true, deliverResult{unresolved: append(unresolved, refused...)}, dErr
	}
	journalSubmissionRuleItems(accounts, spool, from, raw, evalRes.Deliveries, expanded, forwarded, received)
	if len(lastLocal) == 0 {
		var unusedRelay []byte
		lastLocal, unusedRelay = outgoingCopies(accounts, from, raw)
		if len(lastLocal) == 0 {
			lastLocal = unusedRelay
		}
	}
	return true, deliverResult{unresolved: append(unresolved, refused...), localRaw: lastLocal}, nil
}

func emitSubmissionBlockDSNs(cfg *transportRuleConfig, accounts directory.Accounts, spool *relay.Spool, envelope string, blocked []transportrule.BlockedItem, when time.Time) {
	if envelope == "" {
		return
	}
	for i := range blocked {
		logRuleAction(cfg.logger, "trule.blocked", envelope, blocked[i].Recipient, blocked[i].RuleName)
		emitPolicyRejectDSN(accounts, spool, cfg.hostname, envelope, blocked[i].Recipient, "5.7.1 "+blocked[i].Reason, when)
	}
}

func deliverSubmissionRuleItems(accounts directory.Accounts, spool *relay.Spool, from, envelope string, items []transportrule.DeliveryItem, rendered [][]byte, received time.Time) (unresolved []string, lastLocal []byte, err error) {
	for i := range items {
		item := items[i]
		prepared := prepareDeliveryRaw(rendered[i], item)
		prepared, irmErr := applyItemIRMTemplate(accounts, from, item, prepared, received)
		if irmErr != nil {
			return append(unresolved, item.Target), lastLocal, irmErr
		}
		prepared, sensErr := applySensitivityForRuleItem(accounts, from, item.Target, item.SensitivityLabelID, item.RequireEncryption, prepared, received)
		if sensErr != nil {
			return append(unresolved, item.Target), lastLocal, sensErr
		}
		localRaw, relayRaw := outgoingCopies(accounts, from, prepared)
		lastLocal = localRaw
		unres, dErr := Deliver(accounts, envelope, []string{item.Target}, localRaw, received)
		if dErr != nil {
			return append(unresolved, unres...), lastLocal, dErr
		}
		if spool != nil && len(unres) > 0 {
			stuck, rErr := relayUnresolvedWithPriority(accounts, spool, envelope, unres, relayRaw, received, nil, item.MTPriority)
			if rErr != nil {
				return append(unresolved, stuck...), lastLocal, rErr
			}
			unres = stuck
		}
		unresolved = append(unresolved, unres...)
	}
	return unresolved, lastLocal, nil
}

func profileForDeliveries(dir TransportRuleDirectory, logger *logging.Logger, sender string, items []transportrule.DeliveryItem) map[string]string {
	for i := range items {
		if len(items[i].Disclaimers) > 0 {
			return resolveSenderProfile(dir, logger, sender)
		}
	}
	return nil
}

func resolveSenderProfile(dir TransportRuleDirectory, logger *logging.Logger, sender string) map[string]string {
	low := strings.ToLower(strings.TrimSpace(sender))
	fallback := map[string]string{
		"email":  low,
		"domain": domainPart(low),
	}
	if dir == nil || low == "" {
		return fallback
	}
	prof, err := dir.SenderProfile(low)
	if err != nil {
		logging.SettingsReadFailed(logger, "mta", "sender_profile", "disclaimer profile skipped, using envelope fallback", err)
		return fallback
	}
	if prof == nil {
		return fallback
	}
	return prof
}

func sliceOfSame(raw []byte, n int) [][]byte {
	out := make([][]byte, n)
	for i := range n {
		out[i] = raw
	}
	return out
}

func resolveDeliveryDisclaimersWithBases(sender string, profile map[string]string, bases [][]byte, items []transportrule.DeliveryItem) (kept []transportrule.DeliveryItem, rendered [][]byte, blocked []transportrule.BlockedItem) {
	for i := range items {
		item := items[i]
		baseRaw := bases[i]
		if len(item.Disclaimers) == 0 {
			kept = append(kept, item)
			rendered = append(rendered, baseRaw)
			continue
		}
		res := transportrule.ApplyDisclaimers(baseRaw, sender, profile, item.Disclaimers)
		if res.Outcome == transportrule.DisclaimerRejected {
			blocked = append(blocked, transportrule.BlockedItem{
				Recipient: item.Target,
				RuleID:    res.RuleID,
				RuleName:  res.RuleName,
				Reason:    res.Reason,
			})
			continue
		}
		kept = append(kept, item)
		rendered = append(rendered, res.Raw)
	}
	return kept, rendered, blocked
}

func emitPolicyRejectDSN(accounts directory.Accounts, spool *relay.Spool, hostname, sender, failed, reason string, when time.Time) {
	if sender == "" {
		return
	}
	report, err := BounceWithStatus(hostname, sender, failed, reason, "5.7.1", when)
	if err != nil {
		logPassFailure("trule-dsn", sender, nil, err)
		return
	}
	unresolved, dErr := Deliver(accounts, "", []string{sender}, report, when)
	if dErr != nil {
		logPassFailure("trule-dsn", sender, nil, dErr)
		return
	}
	if len(unresolved) > 0 && spool != nil {
		if rErr := spool.Enqueue("", unresolved, report, when); rErr != nil {
			logPassFailure("trule-dsn-relay", sender, nil, rErr)
		}
	}
}

func logDroppedRecipients(logger *logging.Logger, sender string, dropped []transportrule.DroppedItem) {
	for i := range dropped {
		logRuleAction(logger, "trule.dropped", sender, dropped[i].Recipient, dropped[i].RuleName)
	}
}

func logRuleAction(logger *logging.Logger, event, sender, rcpt, rule string) {
	if logger == nil {
		return
	}
	logger.Emit(logging.Event{
		Level:     logging.LevelInfo,
		Subsystem: logging.MTA,
		Name:      event,
		User:      rcpt,
		Fields:    logging.Fields{"from": sender, "rule": rule},
	})
}
