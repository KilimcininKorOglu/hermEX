package mta

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/relay"
	"hermex/internal/routingmatrix"
	"hermex/internal/smtp"
)

// RoutingMatrixStore defines the directory operations used by the MTA routing matrix.
// *directory.SQLDirectory satisfies this interface directly.
type RoutingMatrixStore interface {
	ListActiveRecipientRoutingRulesForDomain(domainName string) ([]directory.RecipientRoutingRule, error)
	RecordRecipientRoutingHit(hit directory.RecipientRoutingHit) (int64, error)
	GetInboundRoute(id int64) (directory.InboundRoute, bool, error)
}

func (s *session) routingMatrixStore() (RoutingMatrixStore, bool) {
	st, ok := s.accounts.(RoutingMatrixStore)
	return st, ok
}

func (s *session) addForwardWithPriority(domain string, rcpt relay.DSNRecipient, prio *int) {
	domain = strings.ToLower(domain)
	for i := range s.forwards {
		if s.forwards[i].domain == domain && samePriorityPtr(s.forwards[i].priority, prio) {
			s.forwards[i].rcpts = append(s.forwards[i].rcpts, rcpt)
			return
		}
	}
	s.forwards = append(s.forwards, forwardGroup{domain: domain, rcpts: []relay.DSNRecipient{rcpt}, priority: cloneIntPtr(prio)})
}

func samePriorityPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// applyMatrixForExistingTarget runs apply_to_existing rules for a resolved mailbox.
// It returns keepOrig=false when an override/consume/reject/drop rule suppresses the original mailbox.
func (s *session) applyMatrixForExistingTarget(to, notify, orcpt string, orig target) (keepOrig bool, err error) {
	matches, loaded, evalErr := s.evalRoutingMatrix(to, true)
	if evalErr != nil {
		return false, s.tempRouteFailure(to, evalErr)
	}
	if !loaded || len(matches) == 0 {
		return true, nil
	}
	keepOrig = true
	for i := range matches {
		m := matches[i]
		if m.Rule.DeliveryMode != directory.RoutingDeliveryCopy {
			keepOrig = false
		}
		if rErr := s.executeMatrixMatch(m, to, notify, orcpt); rErr != nil {
			return false, rErr
		}
	}
	if !keepOrig && orig.addr != "" {
		return false, nil
	}
	return keepOrig, nil
}

// routeMatrixFallback runs routing matrix rules when no mailbox, list, or spam trap matched.
func (s *session) routeMatrixFallback(to, notify, orcpt string) (handled bool, err error) {
	matches, loaded, evalErr := s.evalRoutingMatrix(to, false)
	if evalErr != nil {
		return true, s.tempRouteFailure(to, evalErr)
	}
	if !loaded || len(matches) == 0 {
		return false, nil
	}
	for i := range matches {
		if rErr := s.executeMatrixMatch(matches[i], to, notify, orcpt); rErr != nil {
			return true, rErr
		}
	}
	return true, nil
}

func (s *session) evalRoutingMatrix(to string, isExisting bool) ([]routingmatrix.MatchResult, bool, error) {
	store, ok := s.routingMatrixStore()
	if !ok {
		return nil, false, nil
	}
	dom := domainPart(to)
	if dom == "" {
		return nil, false, nil
	}
	rules, err := store.ListActiveRecipientRoutingRulesForDomain(dom)
	if err != nil {
		return nil, false, err
	}
	if len(rules) == 0 {
		return nil, false, nil
	}
	matches := routingmatrix.Evaluate(rules, routingmatrix.EvalInput{
		Recipient:  to,
		Sender:     s.from,
		IsExisting: isExisting,
	})
	return matches, true, nil
}

func (s *session) executeMatrixMatch(m routingmatrix.MatchResult, to, notify, orcpt string) error {
	switch m.Rule.TargetType {
	case directory.RoutingTargetMailbox:
		return s.executeMatrixMailbox(m, to, notify, orcpt)
	case directory.RoutingTargetMList:
		return s.executeMatrixMList(m, to, notify)
	case directory.RoutingTargetInboundWebhook:
		return s.executeMatrixWebhook(m, to)
	case directory.RoutingTargetRelay:
		return s.executeMatrixRelay(m, to, notify, orcpt)
	case directory.RoutingTargetReject:
		reason := m.Rule.RejectReason
		if reason == "" {
			reason = directory.RoutingDefaultRejectReason
		}
		s.recordMatrixHit(m, to, "", "reject")
		return &smtp.PermError{Message: "5.7.1 " + reason}
	case directory.RoutingTargetDrop:
		s.matrixDropped = true
		s.recordMatrixHit(m, to, "", "drop")
		return nil
	default:
		return nil
	}
}

func (s *session) executeMatrixMailbox(m routingmatrix.MatchResult, to, notify, orcpt string) error {
	t, ok := resolveDeliveryTarget(s.accounts, m.Rule.TargetValue)
	if !ok {
		s.recordMatrixHit(m, to, m.Rule.TargetValue, "target_missing")
		return &smtp.TempError{Message: "4.3.0 routing target unavailable, please retry later"}
	}
	t.addr = to
	t.mailboxAddr = m.Rule.TargetValue
	t.targetFolder = m.ExpandedFolder
	t.extraHeaders = m.ExpandedHeaders
	t.routingRule = m.Rule.Name
	t.notify = notify
	t.orcpt = orcpt
	if err := s.routeTargetQuotaAndGreylist(t); err != nil {
		return err
	}
	s.recordMatrixHit(m, to, m.Rule.TargetValue, "deliver")
	return nil
}

func (s *session) executeMatrixMList(m routingmatrix.MatchResult, to, notify string) error {
	exp, ok := s.accounts.(MListExpander)
	if !ok {
		return nil
	}
	leaves, isList, res, err := expandMailingList(exp, s.from, m.Rule.TargetValue)
	if err != nil {
		return s.tempRouteFailure(to, err)
	}
	if !isList || res != directory.MListOK {
		s.recordMatrixHit(m, to, m.Rule.TargetValue, "mlist_denied")
		return &smtp.PermError{Message: fmt.Sprintf("5.7.1 posting to list <%s> is not permitted", m.Rule.TargetValue)}
	}
	for i := range leaves {
		if mErr := s.routeListMember(leaves[i], notify, domainPart(m.Rule.TargetValue)); mErr != nil {
			return mErr
		}
	}
	s.recordExpandedLineage(m.Rule.TargetValue, leaves)
	s.recordVERPSource(m.Rule.TargetValue, leaves)
	s.recordMatrixHit(m, to, m.Rule.TargetValue, "expand")
	return nil
}

func (s *session) executeMatrixWebhook(m routingmatrix.MatchResult, to string) error {
	if m.Rule.TargetInboundRouteID == nil || *m.Rule.TargetInboundRouteID <= 0 {
		return nil
	}
	addr := strings.ToLower(strings.TrimSpace(to))
	if s.matrixWebhooks == nil {
		s.matrixWebhooks = map[string][]int64{}
	}
	appendUniqueID(s.matrixWebhooks, addr, *m.Rule.TargetInboundRouteID)
	s.appendInboundVirtual(addr)
	s.recordMatrixHit(m, to, m.Rule.TargetValue, "webhook")
	return nil
}

func appendUniqueID(m map[string][]int64, key string, id int64) {
	list := m[key]
	for i := range list {
		if list[i] == id {
			return
		}
	}
	m[key] = append(list, id)
}

func (s *session) appendInboundVirtual(addr string) {
	for i := range s.inboundVirtual {
		if s.inboundVirtual[i] == addr {
			return
		}
	}
	s.inboundVirtual = append(s.inboundVirtual, addr)
}

func (s *session) executeMatrixRelay(m routingmatrix.MatchResult, to, notify, orcpt string) error {
	if s.spool == nil {
		return &smtp.PermError{Message: fmt.Sprintf("relay denied for <%s>", to)}
	}
	rcpt := relay.DSNRecipient{Addr: m.Rule.TargetValue, Notify: notify, ORCPT: orcpt}
	if s.authUser == "" {
		s.addForwardWithPriority(m.Rule.DomainName, rcpt, m.Rule.RelayPriority)
	} else {
		s.relayTargets = append(s.relayTargets, rcpt)
		if m.Rule.RelayPriority != nil {
			s.matrixRelayPrio = cloneIntPtr(m.Rule.RelayPriority)
		}
	}
	s.recordMatrixHit(m, to, m.Rule.TargetValue, "relay")
	return nil
}

func (s *session) recordMatrixHit(m routingmatrix.MatchResult, originalRcpt, resolvedTarget, action string) {
	observability.RecordRoutingMatrixMatch(m.Rule.TargetType, action)
	store, ok := s.routingMatrixStore()
	if !ok {
		return
	}
	_, err := store.RecordRecipientRoutingHit(directory.RecipientRoutingHit{
		RuleID:            m.Rule.ID,
		RuleName:          m.Rule.Name,
		DomainID:          m.Rule.DomainID,
		DomainName:        m.Rule.DomainName,
		EnvelopeFrom:      s.from,
		OriginalRecipient: originalRcpt,
		ResolvedTarget:    resolvedTarget,
		TargetType:        m.Rule.TargetType,
		TargetFolder:      m.ExpandedFolder,
		Action:            action,
		RemoteIP:          remoteIPString(s.remoteAddr),
		OccurredAt:        time.Now().UTC().Unix(),
	})
	if err != nil && s.logger != nil {
		s.logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "routing_matrix.hit_fail",
			User: originalRcpt, Err: err.Error(),
		})
	}
}

func (s *session) enqueueMatrixInboundWebhooks(sc scoring, raw []byte, received time.Time) {
	if len(s.matrixWebhooks) == 0 {
		return
	}
	store, ok := s.accounts.(inboundRouteStore)
	if !ok {
		return
	}
	mxStore, mxOK := s.routingMatrixStore()
	if !mxOK {
		return
	}
	for rcpt, ids := range s.matrixWebhooks {
		enqueueExplicitInboundRoutes(store, mxStore, s.from, rcpt, ids, raw, sc.verdict.Score, sc.verdict.Spam, received, s.logger)
	}
}

func enqueueExplicitInboundRoutes(
	store inboundRouteStore,
	mxStore RoutingMatrixStore,
	from, rcpt string,
	routeIDs []int64,
	raw []byte,
	spamScore int,
	isSpam bool,
	received time.Time,
	logger *logging.Logger,
) {
	parsed, err := inboundroute.ParseMessage(raw, rcpt, from)
	if err != nil {
		logInboundRouteErr(logger, rcpt, err)
		return
	}
	now := received.Unix()
	for i := range routeIDs {
		rt, found, gErr := mxStore.GetInboundRoute(routeIDs[i])
		if gErr != nil || !found || !rt.Enabled || rt.Paused {
			continue
		}
		if eErr := enqueueOneInboundRoute(store, rt, parsed, spamScore, isSpam, now); eErr != nil {
			logInboundRouteErr(logger, rcpt, eErr)
		}
	}
}

func applyRoutingHeaders(t target, raw []byte) []byte {
	var hdr []byte
	if printableAddress(t.addr) {
		hdr = append(hdr, "Delivered-To: "...)
		hdr = append(hdr, t.addr...)
		hdr = append(hdr, "\r\nX-Original-To: "...)
		hdr = append(hdr, t.addr...)
		hdr = append(hdr, "\r\n"...)
	}
	if safeRule := routingmatrix.SanitizeHeaderValue(t.routingRule); safeRule != "" {
		hdr = append(hdr, "X-HermEX-Routing-Rule: "...)
		hdr = append(hdr, safeRule...)
		hdr = append(hdr, "\r\n"...)
	}
	hdr = appendSortedExtraHeaders(hdr, t.extraHeaders)
	if len(hdr) == 0 {
		return raw
	}
	return append(hdr, raw...)
}

func appendSortedExtraHeaders(hdr []byte, extra map[string]string) []byte {
	if len(extra) == 0 {
		return hdr
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i := range keys {
		val := routingmatrix.SanitizeHeaderValue(extra[keys[i]])
		if val == "" {
			continue
		}
		hdr = append(hdr, keys[i]...)
		hdr = append(hdr, ": "...)
		hdr = append(hdr, val...)
		hdr = append(hdr, "\r\n"...)
	}
	return hdr
}

func resolveSubmissionFolder(st *objectstore.Store, folder int64, targetFolder string) int64 {
	if folder != int64(mapi.PrivateFIDInbox) || targetFolder == "" {
		return folder
	}
	clean := routingmatrix.SanitizeFolderPath(targetFolder)
	if clean == "" {
		return folder
	}
	fid, err := st.EnsureFolderPath(clean)
	if err != nil || fid == 0 {
		return folder
	}
	return fid
}

type submissionMatrixPlan struct {
	kept      []string
	direct    []target
	webhooks  map[string][]int64
	relayPrio *int
	refused   []string
}

func applySubmissionRoutingMatrix(accounts directory.Accounts, from string, recipients []string, raw []byte, received time.Time) submissionMatrixPlan {
	plan := submissionMatrixPlan{kept: make([]string, 0, len(recipients))}
	mxStore, ok := accounts.(RoutingMatrixStore)
	if !ok || len(recipients) == 0 {
		plan.kept = recipients
		return plan
	}
	routeCache := map[string][]directory.RecipientRoutingRule{}
	for i := range recipients {
		rcpt := recipients[i]
		if !applyOneSubmissionMatrix(accounts, mxStore, routeCache, &plan, from, rcpt, received) {
			plan.kept = append(plan.kept, rcpt)
		}
	}
	enqueueSubmissionMatrixWebhooks(accounts, mxStore, from, plan.webhooks, raw, received)
	return plan
}

func applyOneSubmissionMatrix(
	accounts directory.Accounts,
	mxStore RoutingMatrixStore,
	cache map[string][]directory.RecipientRoutingRule,
	plan *submissionMatrixPlan,
	from, rcpt string,
	received time.Time,
) bool {
	dom := domainPart(rcpt)
	if dom == "" {
		return false
	}
	rules, ok := cache[dom]
	if !ok {
		loaded, err := mxStore.ListActiveRecipientRoutingRulesForDomain(dom)
		if err != nil {
			return false
		}
		rules = loaded
		cache[dom] = loaded
	}
	if len(rules) == 0 {
		return false
	}
	_, isExisting := resolveDeliveryTarget(accounts, rcpt)
	matches := routingmatrix.Evaluate(rules, routingmatrix.EvalInput{Recipient: rcpt, Sender: from, IsExisting: isExisting})
	if len(matches) == 0 {
		return false
	}
	return applySubmissionMatches(accounts, mxStore, plan, matches, from, rcpt, received)
}

func applySubmissionMatches(
	accounts directory.Accounts,
	mxStore RoutingMatrixStore,
	plan *submissionMatrixPlan,
	matches []routingmatrix.MatchResult,
	from, rcpt string,
	received time.Time,
) bool {
	keepOrig := false
	for i := range matches {
		m := matches[i]
		if m.Rule.DeliveryMode == directory.RoutingDeliveryCopy {
			keepOrig = true
		}
		handleOneSubmissionMatch(accounts, mxStore, plan, m, from, rcpt, received)
	}
	return !keepOrig
}

func handleOneSubmissionMatch(
	accounts directory.Accounts,
	mxStore RoutingMatrixStore,
	plan *submissionMatrixPlan,
	m routingmatrix.MatchResult,
	from, rcpt string,
	received time.Time,
) {
	switch m.Rule.TargetType {
	case directory.RoutingTargetMailbox:
		applySubMailboxMatch(accounts, mxStore, plan, m, from, rcpt, received)
	case directory.RoutingTargetMList:
		applySubMListMatch(accounts, mxStore, plan, m, from, rcpt, received)
	case directory.RoutingTargetInboundWebhook:
		applySubWebhookMatch(mxStore, plan, m, from, rcpt, received)
	case directory.RoutingTargetRelay:
		plan.kept = append(plan.kept, m.Rule.TargetValue)
		if m.Rule.RelayPriority != nil {
			plan.relayPrio = cloneIntPtr(m.Rule.RelayPriority)
		}
		recordSubmissionMatrixHit(mxStore, m, from, rcpt, m.Rule.TargetValue, "relay", received)
	case directory.RoutingTargetReject:
		plan.refused = append(plan.refused, rcpt)
		recordSubmissionMatrixHit(mxStore, m, from, rcpt, "", "reject", received)
	case directory.RoutingTargetDrop:
		recordSubmissionMatrixHit(mxStore, m, from, rcpt, "", "drop", received)
	}
}

func applySubMailboxMatch(accounts directory.Accounts, mxStore RoutingMatrixStore, plan *submissionMatrixPlan, m routingmatrix.MatchResult, from, rcpt string, received time.Time) {
	t, ok := resolveDeliveryTarget(accounts, m.Rule.TargetValue)
	if !ok {
		return
	}
	t.addr, t.mailboxAddr = rcpt, m.Rule.TargetValue
	t.targetFolder, t.routingRule = m.ExpandedFolder, m.Rule.Name
	t.extraHeaders = maps.Clone(m.ExpandedHeaders)
	plan.direct = append(plan.direct, t)
	recordSubmissionMatrixHit(mxStore, m, from, rcpt, m.Rule.TargetValue, "deliver", received)
}

func applySubMListMatch(accounts directory.Accounts, mxStore RoutingMatrixStore, plan *submissionMatrixPlan, m routingmatrix.MatchResult, from, rcpt string, received time.Time) {
	exp, ok := accounts.(MListExpander)
	if !ok {
		return
	}
	leaves, isList, res, err := expandMailingList(exp, from, m.Rule.TargetValue)
	if err != nil || !isList || res != directory.MListOK {
		return
	}
	plan.kept = append(plan.kept, leaves...)
	recordSubmissionMatrixHit(mxStore, m, from, rcpt, m.Rule.TargetValue, "expand", received)
}

func applySubWebhookMatch(mxStore RoutingMatrixStore, plan *submissionMatrixPlan, m routingmatrix.MatchResult, from, rcpt string, received time.Time) {
	if m.Rule.TargetInboundRouteID == nil || *m.Rule.TargetInboundRouteID <= 0 {
		return
	}
	if plan.webhooks == nil {
		plan.webhooks = map[string][]int64{}
	}
	appendUniqueID(plan.webhooks, strings.ToLower(strings.TrimSpace(rcpt)), *m.Rule.TargetInboundRouteID)
	recordSubmissionMatrixHit(mxStore, m, from, rcpt, m.Rule.TargetValue, "webhook", received)
}

func recordSubmissionMatrixHit(mxStore RoutingMatrixStore, m routingmatrix.MatchResult, from, rcpt, resolved, action string, received time.Time) {
	observability.RecordRoutingMatrixMatch(m.Rule.TargetType, action)
	if _, err := mxStore.RecordRecipientRoutingHit(directory.RecipientRoutingHit{
		RuleID: m.Rule.ID, RuleName: m.Rule.Name, DomainID: m.Rule.DomainID,
		DomainName: m.Rule.DomainName, EnvelopeFrom: from, OriginalRecipient: rcpt,
		ResolvedTarget: resolved, TargetType: m.Rule.TargetType, TargetFolder: m.ExpandedFolder,
		Action: action, OccurredAt: received.UTC().Unix(),
	}); err != nil && defaultLogger.Load() != nil {
		defaultLogger.Load().Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.MTA, Name: "routing_matrix.hit_fail",
			User: rcpt, Err: err.Error(),
		})
	}
}

func enqueueSubmissionMatrixWebhooks(accounts directory.Accounts, mxStore RoutingMatrixStore, from string, hooks map[string][]int64, raw []byte, received time.Time) {
	if len(hooks) == 0 {
		return
	}
	store, ok := accounts.(inboundRouteStore)
	if !ok {
		return
	}
	for rcpt, ids := range hooks {
		enqueueExplicitInboundRoutes(store, mxStore, from, rcpt, ids, raw, 0, false, received, defaultLogger.Load())
	}
}

func deliverSubmissionMatrixTargets(accounts directory.Accounts, envelope string, targets []target, localRaw []byte, received time.Time) error {
	if len(targets) == 0 {
		return nil
	}
	batches := map[int][]DeliverItem{}
	for i := range targets {
		t := targets[i]
		tRaw := markDeliveryHeaders(t, localRaw)
		meta := deliveryMeta{targetFolder: t.targetFolder}
		if t.remote {
			appendRemoteBatchWithMeta(batches, t, tRaw, nil, int64(mapi.PrivateFIDInbox), meta)
			continue
		}
		if err := deliverWithMeta(accounts, envelope, t.addr, t.path, tRaw, received, int64(mapi.PrivateFIDInbox), meta); err != nil {
			return err
		}
	}
	return flushRemoteBatches(batches, envelope, received)
}
