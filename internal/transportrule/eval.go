package transportrule

import (
	"fmt"
	"strings"

	"hermex/internal/directory"
)

const (
	// maxReceivedHops mirrors RFC 5321 §6.3 transport loop detection ceilings.
	maxReceivedHops = 30
	// maxLoopHops limits redirect/bcc rule target fanout depth per evaluation.
	maxRuleRedirects = 20
)

// DomainResolver resolves mail domains to their tenancy scope.
type DomainResolver interface {
	ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error)
}

// EvalInput carries one message submission or intake context to Evaluate.
type EvalInput struct {
	Sender     string
	Recipients []string
	AuthUser   string
	Msg        ExtractedMessage
	Resolver   DomainResolver
}

// DeliveryItem describes one permitted or redirected delivery target together
// with the accumulated add_header, disclaimer, and priority operations for that recipient copy.
type DeliveryItem struct {
	Target             string
	OrigRecipient      string
	IsRedirect         bool
	IsBCC              bool
	AddHeaders         []directory.HeaderOp
	Disclaimers        []directory.AppliedDisclaimer
	MTPriority         *int
	IRMTemplateID      string
	SensitivityLabelID string
	RequireEncryption  bool
}

// BlockedItem describes a recipient rejected by a block rule.
type BlockedItem struct {
	Recipient string
	RuleID    int64
	RuleName  string
	Reason    string
}

// DroppedItem describes a recipient silently dropped by a drop rule.
type DroppedItem struct {
	Recipient string
	RuleID    int64
	RuleName  string
}

// ModeratedBatch groups recipients held under the same rule pending approval.
type ModeratedBatch struct {
	RuleID      int64
	RuleName    string
	ScopeType   string
	ScopeID     int64
	DomainID    int64
	OrgID       int64
	Direction   string
	Recipients  []string
	Moderators  []string
	AddHeaders  []directory.HeaderOp
	Disclaimers []directory.AppliedDisclaimer
	ExpireHours *int
}

// EvalResult holds the partitioned outcome of evaluating transport rules across
// all recipients of a message.
type EvalResult struct {
	Deliveries []DeliveryItem
	Blocked    []BlockedItem
	Dropped    []DroppedItem
	Moderated  []ModeratedBatch
}

type domainMeta struct {
	domainID int64
	orgID    int64
	local    bool
}

type evalCtx struct {
	input         EvalInput
	senderDom     domainMeta
	seenDom       map[string]domainMeta
	priorRedirect map[string]bool
	emittedExtra  map[string]bool
	modIndex      map[string]int
}

// Evaluate applies enabled rules in rules order (global -> org -> domain,
// priority ASC, id ASC) per recipient, partitioning targets into Deliveries,
// Blocked, Dropped, and Moderated batches.
func Evaluate(rules []directory.TransportRule, input EvalInput) (EvalResult, error) {
	ctx := &evalCtx{
		input:         input,
		seenDom:       make(map[string]domainMeta),
		priorRedirect: priorRedirectSet(input.Msg),
		emittedExtra:  make(map[string]bool),
		modIndex:      make(map[string]int),
	}
	var err error
	ctx.senderDom, err = ctx.lookup(domainOf(input.Sender))
	if err != nil {
		return EvalResult{}, err
	}

	var res EvalResult
	for i := range input.Recipients {
		if err := ctx.evalRecipient(rules, input.Recipients[i], &res); err != nil {
			return EvalResult{}, err
		}
	}
	return res, nil
}

func priorRedirectSet(msg ExtractedMessage) map[string]bool {
	out := make(map[string]bool)
	vals := msg.Headers.Values(LoopHeaderName)
	for i := range vals {
		addr := strings.ToLower(strings.TrimSpace(vals[i]))
		if addr != "" {
			out[addr] = true
		}
	}
	return out
}

func (c *evalCtx) lookup(dom string) (domainMeta, error) {
	dom = strings.ToLower(strings.TrimSpace(dom))
	if dom == "" || c.input.Resolver == nil {
		return domainMeta{}, nil
	}
	if m, ok := c.seenDom[dom]; ok {
		return m, nil
	}
	did, oid, local, err := c.input.Resolver.ResolveDomain(dom)
	if err != nil {
		return domainMeta{}, err
	}
	m := domainMeta{domainID: did, orgID: oid, local: local}
	c.seenDom[dom] = m
	return m, nil
}

func (c *evalCtx) direction(rcptDom domainMeta) string {
	senderLocal := c.senderDom.local
	rcptLocal := rcptDom.local
	switch {
	case senderLocal && rcptLocal:
		return directory.RuleDirInternal
	case senderLocal && !rcptLocal:
		return directory.RuleDirOutbound
	case !senderLocal && rcptLocal:
		return directory.RuleDirInbound
	default:
		return directory.RuleDirAny
	}
}

func (c *evalCtx) ruleAppliesToScope(r directory.TransportRule, rcptDom domainMeta) bool {
	switch r.ScopeType {
	case directory.RuleScopeGlobal:
		return true
	case directory.RuleScopeOrg:
		return r.ScopeID > 0 && (c.senderDom.orgID == r.ScopeID || rcptDom.orgID == r.ScopeID)
	case directory.RuleScopeDomain:
		return r.ScopeID > 0 && (c.senderDom.domainID == r.ScopeID || rcptDom.domainID == r.ScopeID)
	default:
		return false
	}
}

func (c *evalCtx) ruleAppliesToDirection(ruleDir, actualDir string) bool {
	if ruleDir == "" || ruleDir == directory.RuleDirAny {
		return true
	}
	return ruleDir == actualDir
}

type recipientState struct {
	origTarget         string
	activeTarget       string
	replaced           bool
	terminated         bool
	headers            []directory.HeaderOp
	disclaimers        []directory.AppliedDisclaimer
	mtPriority         *int
	irmTemplateID      string
	sensitivityLabelID string
	requireEncryption  bool
	bccs               []string
	blocked            *BlockedItem
	dropped            *DroppedItem
	moderatedRule      *directory.TransportRule
}

func (c *evalCtx) evalRecipient(rules []directory.TransportRule, rcpt string, res *EvalResult) error {
	rcptDom, err := c.lookup(domainOf(rcpt))
	if err != nil {
		return err
	}
	dir := c.direction(rcptDom)
	st := &recipientState{origTarget: rcpt, activeTarget: rcpt}

	for i := range rules {
		r := rules[i]
		if !c.shouldEvalRule(r, rcptDom, dir, st.origTarget) {
			continue
		}
		applyRuleToState(r, st)
		if st.terminated || r.StopProcessing {
			break
		}
	}

	c.appendExtraTargets(st, res)
	c.finalizePrimaryRecipient(st, rcptDom, dir, res)
	return nil
}

func (c *evalCtx) shouldEvalRule(r directory.TransportRule, rcptDom domainMeta, dir, rcpt string) bool {
	if !r.Enabled || !c.ruleAppliesToScope(r, rcptDom) || !c.ruleAppliesToDirection(r.Direction, dir) {
		return false
	}
	if !MatchesConditions(r.Conditions, c.input.Msg, c.input.Sender, rcpt) {
		return false
	}
	if HasConditions(r.Exceptions) && MatchesConditions(r.Exceptions, c.input.Msg, c.input.Sender, rcpt) {
		return false
	}
	return true
}

func applyRuleToState(r directory.TransportRule, st *recipientState) {
	if len(r.Actions.AddHeaders) > 0 {
		st.headers = append(st.headers, r.Actions.AddHeaders...)
	}
	if r.Actions.Disclaimer != nil {
		st.disclaimers = appendUniqueDisclaimer(st.disclaimers, directory.AppliedDisclaimer{
			RuleID:   r.ID,
			RuleName: r.Name,
			Op:       *r.Actions.Disclaimer,
		})
	}
	if r.Actions.SetMTPriority != nil {
		p := *r.Actions.SetMTPriority
		st.mtPriority = &p
	}
	if tplID := strings.TrimSpace(r.Actions.ApplyIRMTemplate); tplID != "" {
		st.irmTemplateID = tplID
	}
	if lblID := strings.TrimSpace(r.Actions.ApplySensitivityLabel); lblID != "" {
		st.sensitivityLabelID = lblID
	}
	if r.Actions.RequireEncryption {
		st.requireEncryption = true
	}
	st.bccs = append(st.bccs, r.Actions.BccTo...)
	if len(r.Actions.RedirectTo) > 0 {
		st.activeTarget = r.Actions.RedirectTo[0]
		st.replaced = true
		for i := 1; i < len(r.Actions.RedirectTo); i++ {
			st.bccs = append(st.bccs, r.Actions.RedirectTo[i])
		}
	}
	applyTerminalAction(r, st)
}

func applyTerminalAction(r directory.TransportRule, st *recipientState) {
	switch {
	case r.Actions.Block:
		reason := r.Actions.RejectReason
		if reason == "" {
			reason = fmt.Sprintf("rejected by transport rule %q", r.Name)
		}
		st.blocked = &BlockedItem{Recipient: st.origTarget, RuleID: r.ID, RuleName: r.Name, Reason: reason}
		st.terminated = true
	case r.Actions.Drop:
		st.dropped = &DroppedItem{Recipient: st.origTarget, RuleID: r.ID, RuleName: r.Name}
		st.terminated = true
	case r.Actions.Moderate:
		rCopy := r
		st.moderatedRule = &rCopy
		st.terminated = true
	}
}

func (c *evalCtx) appendExtraTargets(st *recipientState, res *EvalResult) {
	if st.blocked != nil || st.dropped != nil || c.input.Msg.ReceivedCount >= maxReceivedHops {
		return
	}
	for i := range st.bccs {
		addr := st.bccs[i]
		if !c.canEmitExtra(addr, st.origTarget) {
			continue
		}
		c.emittedExtra[strings.ToLower(addr)] = true
		res.Deliveries = append(res.Deliveries, DeliveryItem{
			Target:             addr,
			OrigRecipient:      st.origTarget,
			IsBCC:              true,
			AddHeaders:         cloneHeaderOps(st.headers),
			Disclaimers:        cloneDisclaimers(st.disclaimers),
			MTPriority:         cloneIntPtr(st.mtPriority),
			IRMTemplateID:      st.irmTemplateID,
			SensitivityLabelID: st.sensitivityLabelID,
			RequireEncryption:  st.requireEncryption,
		})
	}
}

func (c *evalCtx) canEmitExtra(target, orig string) bool {
	if len(c.emittedExtra) >= maxRuleRedirects {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(target))
	if low == "" || low == strings.ToLower(strings.TrimSpace(orig)) {
		return false
	}
	if c.priorRedirect[low] || c.emittedExtra[low] {
		return false
	}
	return true
}

func (c *evalCtx) finalizePrimaryRecipient(st *recipientState, rcptDom domainMeta, dir string, res *EvalResult) {
	switch {
	case st.blocked != nil:
		res.Blocked = append(res.Blocked, *st.blocked)
	case st.dropped != nil:
		res.Dropped = append(res.Dropped, *st.dropped)
	case st.moderatedRule != nil:
		c.addModerated(st, rcptDom, dir, res)
	case st.replaced:
		if c.canRedirectPrimary(st.activeTarget) {
			res.Deliveries = append(res.Deliveries, DeliveryItem{
				Target:             st.activeTarget,
				OrigRecipient:      st.origTarget,
				IsRedirect:         true,
				AddHeaders:         cloneHeaderOps(st.headers),
				Disclaimers:        cloneDisclaimers(st.disclaimers),
				MTPriority:         cloneIntPtr(st.mtPriority),
				IRMTemplateID:      st.irmTemplateID,
				SensitivityLabelID: st.sensitivityLabelID,
				RequireEncryption:  st.requireEncryption,
			})
		}
	default:
		res.Deliveries = append(res.Deliveries, DeliveryItem{
			Target:             st.origTarget,
			OrigRecipient:      st.origTarget,
			AddHeaders:         cloneHeaderOps(st.headers),
			Disclaimers:        cloneDisclaimers(st.disclaimers),
			MTPriority:         cloneIntPtr(st.mtPriority),
			IRMTemplateID:      st.irmTemplateID,
			SensitivityLabelID: st.sensitivityLabelID,
			RequireEncryption:  st.requireEncryption,
		})
	}
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (c *evalCtx) canRedirectPrimary(target string) bool {
	if c.input.Msg.ReceivedCount >= maxReceivedHops {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(target))
	return low != "" && !c.priorRedirect[low]
}

func (c *evalCtx) addModerated(st *recipientState, rcptDom domainMeta, dir string, res *EvalResult) {
	r := st.moderatedRule
	domID, orgID := resolveModerationScopeIDs(*r, c.senderDom, rcptDom)
	key := fmt.Sprintf("%d:%d:%d:%s", r.ID, domID, orgID, dir)
	if idx, ok := c.modIndex[key]; ok {
		res.Moderated[idx].Recipients = appendUniqueAddr(res.Moderated[idx].Recipients, st.activeTarget)
		res.Moderated[idx].AddHeaders = mergeHeaderOps(res.Moderated[idx].AddHeaders, st.headers)
		res.Moderated[idx].Disclaimers = mergeDisclaimers(res.Moderated[idx].Disclaimers, st.disclaimers)
		return
	}
	c.modIndex[key] = len(res.Moderated)
	res.Moderated = append(res.Moderated, ModeratedBatch{
		RuleID:      r.ID,
		RuleName:    r.Name,
		ScopeType:   r.ScopeType,
		ScopeID:     r.ScopeID,
		DomainID:    domID,
		OrgID:       orgID,
		Direction:   dir,
		Recipients:  []string{st.activeTarget},
		Moderators:  append([]string(nil), r.Actions.Moderators...),
		AddHeaders:  cloneHeaderOps(st.headers),
		Disclaimers: cloneDisclaimers(st.disclaimers),
		ExpireHours: r.Actions.ExpireHours,
	})
}

func resolveModerationScopeIDs(r directory.TransportRule, sndDom, rcptDom domainMeta) (domID, orgID int64) {
	switch r.ScopeType {
	case directory.RuleScopeDomain:
		domID = r.ScopeID
		if rcptDom.domainID == domID {
			orgID = rcptDom.orgID
		} else {
			orgID = sndDom.orgID
		}
	case directory.RuleScopeOrg:
		orgID = r.ScopeID
		if rcptDom.orgID == orgID {
			domID = rcptDom.domainID
		} else {
			domID = sndDom.domainID
		}
	default:
		if rcptDom.local {
			domID, orgID = rcptDom.domainID, rcptDom.orgID
		} else {
			domID, orgID = sndDom.domainID, sndDom.orgID
		}
	}
	return domID, orgID
}

func appendUniqueAddr(list []string, addr string) []string {
	for i := range list {
		if strings.EqualFold(list[i], addr) {
			return list
		}
	}
	return append(list, addr)
}

func cloneHeaderOps(in []directory.HeaderOp) []directory.HeaderOp {
	if len(in) == 0 {
		return nil
	}
	out := make([]directory.HeaderOp, len(in))
	copy(out, in)
	return out
}

func mergeHeaderOps(a, b []directory.HeaderOp) []directory.HeaderOp {
	out := cloneHeaderOps(a)
	for i := range b {
		if !hasHeaderOp(out, b[i]) {
			out = append(out, b[i])
		}
	}
	return out
}

func hasHeaderOp(ops []directory.HeaderOp, op directory.HeaderOp) bool {
	for i := range ops {
		if strings.EqualFold(ops[i].Name, op.Name) && ops[i].Value == op.Value {
			return true
		}
	}
	return false
}

func cloneDisclaimers(in []directory.AppliedDisclaimer) []directory.AppliedDisclaimer {
	if len(in) == 0 {
		return nil
	}
	out := make([]directory.AppliedDisclaimer, len(in))
	copy(out, in)
	return out
}

func appendUniqueDisclaimer(list []directory.AppliedDisclaimer, item directory.AppliedDisclaimer) []directory.AppliedDisclaimer {
	for i := range list {
		if list[i].RuleID == item.RuleID && item.RuleID > 0 {
			return list
		}
	}
	return append(list, item)
}

func mergeDisclaimers(a, b []directory.AppliedDisclaimer) []directory.AppliedDisclaimer {
	out := cloneDisclaimers(a)
	for i := range b {
		out = appendUniqueDisclaimer(out, b[i])
	}
	return out
}
