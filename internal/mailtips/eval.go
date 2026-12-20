package mailtips

import (
	"context"
	"strings"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/routingmatrix"
	"hermex/internal/sendas"
	"hermex/internal/transportrule"
)

const maxMemberDepth = 20

// RemoteBridge fetches MailTips details from a remote cluster pod.
type RemoteBridge interface {
	ResolveUserRemote(email string) (int, bool)
	GetMailTipsDetail(ctx context.Context, nodeID int, target string, now int64) (podbridge.MailTipsResp, error)
}

// targetLookupDir is implemented by *directory.SQLDirectory.
type targetLookupDir interface {
	LookupMailTipTarget(address string) (directory.MailTipTarget, error)
	DomainInCallerScope(caller, domain string) (bool, error)
	ResolveAddressScope(caller, address string) (bool, error)
}

type messageSizeDir interface {
	GetMessageSizeSettings() (directory.MessageSizeSettings, bool, error)
}

type mlistExpanderDir interface {
	ExpandMList(listAddr, from string) ([]string, directory.MListResult, error)
	BrowseMListMembers(listAddr string) ([]string, bool, error)
}

type transportRuleDir interface {
	ListActiveTransportRules() ([]directory.TransportRule, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
}

type routingRuleDir interface {
	ListActiveRecipientRoutingRulesForDomain(domainName string) ([]directory.RecipientRoutingRule, error)
}

// Evaluator computes MS-OXWMT MailTips against a directory, object stores, and optional pod bridge.
type Evaluator struct {
	Accounts directory.Accounts
	Bridge   RemoteBridge
}

// ResolveEffectiveSender validates whether caller may query tips as sendingAs.
// An empty sendingAs or the caller's own address resolves to caller.
func (e Evaluator) ResolveEffectiveSender(caller, sendingAs string) (string, bool) {
	c := strings.ToLower(strings.TrimSpace(caller))
	s := strings.ToLower(strings.TrimSpace(sendingAs))
	if s == "" || s == c {
		return c, true
	}
	if id, ok := e.Accounts.(directory.Identifier); ok {
		ids, err := id.Identities(c)
		if err == nil {
			for i := range ids {
				if strings.EqualFold(ids[i], s) {
					return s, true
				}
			}
		}
	}
	if rep, _, grant := sendas.Resolve(e.Accounts, c, s); grant != sendas.GrantNone && rep != "" {
		return strings.ToLower(rep), true
	}
	return c, false
}

// Evaluate builds one Result per recipient for caller sending as sender.
func (e Evaluator) Evaluate(ctx context.Context, caller, sender string, rcpts []Recipient, req Requested, now int64) []Result {
	maxBytes, hasMax := e.loadMaxMessageSize()
	trRules, trRes := e.loadTransportRules()
	out := make([]Result, 0, len(rcpts))
	for i := range rcpts {
		r := e.evalOne(ctx, caller, sender, rcpts[i], req, now, maxBytes, hasMax, trRules, trRes)
		r.PendingTokens = FormatRequestedSlice(r.Pending)
		out = append(out, r)
	}
	return out
}

func (e Evaluator) loadMaxMessageSize() (int, bool) {
	ms, ok := e.Accounts.(messageSizeDir)
	if !ok {
		return directory.DefaultMaxInboundBytes, true
	}
	s, found, err := ms.GetMessageSizeSettings()
	if err != nil {
		return 0, false
	}
	if !found {
		return directory.DefaultMaxInboundBytes, true
	}
	if s.MaxInboundBytes <= 0 {
		return 0, false
	}
	return int(s.MaxInboundBytes), true
}

type ruleDomainAdapter struct {
	dir transportRuleDir
}

func (a ruleDomainAdapter) ResolveDomain(domain string) (int64, int64, bool, error) {
	return a.dir.DomainScope(domain)
}

func (e Evaluator) loadTransportRules() ([]directory.TransportRule, transportrule.DomainResolver) {
	td, ok := e.Accounts.(transportRuleDir)
	if !ok {
		return nil, nil
	}
	rules, err := td.ListActiveTransportRules()
	if err != nil || len(rules) == 0 {
		return nil, nil
	}
	return filterPolicyRules(rules), ruleDomainAdapter{dir: td}
}

func filterPolicyRules(in []directory.TransportRule) []directory.TransportRule {
	out := make([]directory.TransportRule, 0, len(in))
	for i := range in {
		if isAddressOnlyRule(in[i]) {
			out = append(out, in[i])
		}
	}
	return out
}

func isAddressOnlyRule(r directory.TransportRule) bool {
	if !r.Enabled {
		return false
	}
	c := r.Conditions
	if len(c.SubjectContains) > 0 || c.SubjectRegex != "" || c.BodyRegex != "" || len(c.Headers) > 0 {
		return false
	}
	if len(c.AttachmentExtensions) > 0 || len(c.AttachmentTypes) > 0 || c.AttachmentNameRegex != "" {
		return false
	}
	return c.MinSizeBytes == 0 && c.MaxSizeBytes == 0
}

func (e Evaluator) evalOne(
	ctx context.Context,
	caller, sender string,
	rcpt Recipient,
	req Requested,
	now int64,
	maxBytes int,
	hasMax bool,
	trRules []directory.TransportRule,
	trRes transportrule.DomainResolver,
) Result {
	addr := strings.TrimSpace(rcpt.EmailAddress)
	rt := strings.ToUpper(strings.TrimSpace(rcpt.RoutingType))
	if rt == "" {
		rt = "SMTP"
	}
	res := Result{EmailAddress: addr, RoutingType: rt}
	if req.Has(TipMaxMessageSize) && hasMax {
		v := maxBytes
		res.MaxMessageSize = &v
	}

	target, inScope, hasScopeModel := e.resolveTarget(caller, addr)
	if !hasScopeModel {
		e.applyNoScopeResult(&res, req, rt, addr)
		return res
	}
	e.applyScopeAndValidity(&res, req, rt, addr, target, inScope)
	if res.InvalidRecipient != nil && *res.InvalidRecipient {
		return res
	}
	if inScope {
		e.applyInScopeTips(ctx, &res, caller, sender, addr, target, req, now)
	} else {
		e.applyExternalCounts(&res, req)
	}
	e.applyTransportPolicyTips(&res, sender, addr, req, trRules, trRes)
	return res
}

func (e Evaluator) applyNoScopeResult(res *Result, req Requested, rt, addr string) {
	if req.Has(TipInvalidRecipient) {
		inv := isSyntaxInvalid(rt, addr)
		res.InvalidRecipient = &inv
	}
	if req.Has(TipScope) {
		sc := ScopeNone
		res.Scope = &sc
	}
	e.applyExternalCounts(res, req)
}

func (e Evaluator) applyScopeAndValidity(res *Result, req Requested, rt, addr string, target directory.MailTipTarget, inScope bool) {
	inv := false
	if isSyntaxInvalid(rt, addr) {
		inv = true
	} else if rt == "EX" {
		inv = !inScope || target.Kind == directory.MailTipKindUnknown
	} else if inScope && target.Kind == directory.MailTipKindUnknown {
		inv = true
	}
	if req.Has(TipInvalidRecipient) {
		res.InvalidRecipient = &inv
	}
	if req.Has(TipScope) {
		sc := ScopeExternal
		if inScope {
			sc = ScopeInternal
		}
		res.Scope = &sc
	}
}

func isSyntaxInvalid(rt, addr string) bool {
	if addr == "" {
		return true
	}
	if rt == "EX" {
		return false
	}
	dom := directory.AddressDomain(addr)
	return dom == "" || !strings.Contains(dom, ".")
}

func (e Evaluator) resolveTarget(caller, addr string) (directory.MailTipTarget, bool, bool) {
	sc, hasScope := e.Accounts.(directory.ScopeChecker)
	if !hasScope {
		return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, false, false
	}
	if tl, ok := e.Accounts.(targetLookupDir); ok {
		return e.resolveSQLTarget(tl, caller, addr)
	}
	return e.resolveStaticTarget(sc, caller, addr)
}

func (e Evaluator) resolveSQLTarget(tl targetLookupDir, caller, addr string) (directory.MailTipTarget, bool, bool) {
	t, err := tl.LookupMailTipTarget(addr)
	if err != nil {
		return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, false, true
	}
	if t.Kind != directory.MailTipKindUnknown {
		inScope, sErr := tl.ResolveAddressScope(caller, addr)
		if sErr == nil && inScope {
			return t, true, true
		}
		// Keep cross-tenant hosted targets indistinguishable from external recipients.
		return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, false, true
	}
	dom := directory.AddressDomain(addr)
	if dom == "" {
		return t, false, true
	}
	domInScope, dErr := tl.DomainInCallerScope(caller, dom)
	return t, dErr == nil && domInScope, true
}

func (e Evaluator) resolveStaticTarget(sc directory.ScopeChecker, caller, addr string) (directory.MailTipTarget, bool, bool) {
	path, ok := e.Accounts.Resolve(addr)
	if !ok {
		if ld, hasLD := e.Accounts.(directory.LocalDomains); hasLD {
			dom := directory.AddressDomain(addr)
			if dom != "" && strings.EqualFold(dom, directory.AddressDomain(caller)) {
				if local, err := ld.IsLocalDomain(dom); err == nil && local {
					return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, true, true
				}
			}
		}
		return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, false, true
	}
	same, err := sc.SameScope(caller, addr)
	if err != nil || !same {
		return directory.MailTipTarget{Kind: directory.MailTipKindUnknown}, false, true
	}
	return directory.MailTipTarget{
		Kind:      directory.MailTipKindMailbox,
		Canonical: strings.ToLower(addr),
		Maildir:   path,
	}, true, true
}

func (e Evaluator) applyInScopeTips(
	ctx context.Context,
	res *Result,
	caller, sender, addr string,
	target directory.MailTipTarget,
	req Requested,
	now int64,
) {
	if req.Has(TipCustomMailTip) && target.CustomMailTip != "" {
		res.CustomMailTip = target.CustomMailTip
	}
	switch target.Kind {
	case directory.MailTipKindMailbox, directory.MailTipKindCatchAll:
		e.applyMailboxTips(ctx, res, sender, addr, target, req, now)
	case directory.MailTipKindMList:
		e.applyMListTips(res, caller, sender, addr, target, req)
	case directory.MailTipKindRouting:
		e.applyRoutingMatrixTip(res, sender, addr, req)
	default:
		e.applySingleInternalCounts(res, req)
	}
}

func (e Evaluator) applyMailboxTips(ctx context.Context, res *Result, _ string, addr string, target directory.MailTipTarget, req Requested, now int64) {
	e.applySingleInternalCounts(res, req)
	if target.Status == directory.UserStatusSuspended && req.Has(TipDeliveryRestriction) {
		restricted := true
		res.DeliveryRestricted = &restricted
	}
	if !req.Has(TipOutOfOffice) && !req.Has(TipMailboxFull) {
		return
	}
	if e.Bridge != nil {
		targetAddr := canonicalOr(target.Canonical, addr)
		if nodeID, remote := e.Bridge.ResolveUserRemote(targetAddr); remote {
			e.applyRemoteMailboxTips(ctx, res, nodeID, targetAddr, req, now)
			return
		}
	}
	if target.Maildir == "" {
		return
	}
	readLocalMailboxTips(target.Maildir, res, req, now)
}

func readLocalMailboxTips(maildir string, res *Result, req Requested, now int64) {
	st, err := objectstore.OpenExisting(maildir)
	if err != nil {
		res.Pending |= req & (TipOutOfOffice | TipMailboxFull)
		return
	}
	if req.Has(TipOutOfOffice) {
		if cfg, oErr := st.GetOOFSettings(); oErr == nil && cfg.OOFActive(now) && cfg.InternalReply != "" {
			res.OutOfOffice = &OutOfOfficeTip{Message: cfg.InternalReply, Start: cfg.Start, End: cfg.End}
		}
	}
	if req.Has(TipMailboxFull) {
		if full, qErr := st.OverReceiveQuota(); qErr == nil {
			res.MailboxFull = &full
		}
	}
	if cErr := st.Close(); cErr != nil {
		res.Pending |= req & (TipOutOfOffice | TipMailboxFull)
	}
}

func (e Evaluator) applyRemoteMailboxTips(ctx context.Context, res *Result, nodeID int, target string, req Requested, now int64) {
	detail, err := e.Bridge.GetMailTipsDetail(ctx, nodeID, target, now)
	if err != nil {
		res.Pending |= req & (TipOutOfOffice | TipMailboxFull)
		return
	}
	if req.Has(TipOutOfOffice) && detail.ActiveOOF != "" {
		res.OutOfOffice = &OutOfOfficeTip{Message: detail.ActiveOOF, Start: detail.OOFStart, End: detail.OOFEnd}
	}
	if req.Has(TipMailboxFull) {
		full := detail.MailboxFull
		res.MailboxFull = &full
	}
}

func (e Evaluator) applyMListTips(res *Result, caller, sender, addr string, target directory.MailTipTarget, req Requested) {
	listAddr := canonicalOr(target.Canonical, addr)
	e.applyMListMemberCounts(res, caller, listAddr, req)
	e.applyMListPolicy(res, sender, listAddr, target, req)
}

func (e Evaluator) applyMListMemberCounts(res *Result, caller, listAddr string, req Requested) {
	if !req.Has(TipTotalMemberCount) && !req.Has(TipExternalMemberCount) {
		return
	}
	total, ext := e.countMListMembers(caller, listAddr)
	if req.Has(TipTotalMemberCount) {
		res.TotalMemberCount = &total
	}
	if req.Has(TipExternalMemberCount) {
		res.ExternalMemberCount = &ext
	}
}

func (e Evaluator) applyMListPolicy(res *Result, sender, listAddr string, target directory.MailTipTarget, req Requested) {
	if req.Has(TipDeliveryRestriction) {
		if exp, ok := e.Accounts.(mlistExpanderDir); ok {
			_, mRes, err := exp.ExpandMList(listAddr, sender)
			if err == nil && mRes != directory.MListOK && mRes != directory.MListNone {
				v := true
				res.DeliveryRestricted = &v
			}
		}
	}
	if req.Has(TipModerationStatus) && target.ModerationEnabled {
		mod := !isMListModerator(sender, target.ListOwner, target.Moderators)
		res.IsModerated = &mod
	}
}

func (e Evaluator) countMListMembers(caller, listAddr string) (total, external int) {
	exp, ok := e.Accounts.(mlistExpanderDir)
	if !ok {
		return 0, 0
	}
	seen := map[string]bool{strings.ToLower(strings.TrimSpace(listAddr)): true}
	leaves := collectUniqueLeaves(exp, listAddr, seen, 0)
	total = len(leaves)
	tl, hasTL := e.Accounts.(targetLookupDir)
	for i := range leaves {
		if !hasTL {
			continue
		}
		inScope, err := tl.ResolveAddressScope(caller, leaves[i])
		if err != nil || !inScope {
			external++
		}
	}
	return total, external
}

func collectUniqueLeaves(exp mlistExpanderDir, listAddr string, seen map[string]bool, depth int) []string {
	if depth >= maxMemberDepth {
		return nil
	}
	members, ok, err := exp.BrowseMListMembers(listAddr)
	if err != nil || !ok {
		return nil
	}
	var out []string
	for i := range members {
		m := strings.ToLower(strings.TrimSpace(members[i]))
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		sub, isList, sErr := exp.BrowseMListMembers(m)
		if sErr == nil && isList {
			if len(sub) > 0 {
				out = append(out, collectUniqueLeaves(exp, m, seen, depth+1)...)
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

func isMListModerator(sender, owner string, moderators []string) bool {
	s := strings.ToLower(strings.TrimSpace(sender))
	if s == "" {
		return false
	}
	if len(moderators) > 0 {
		for i := range moderators {
			if strings.EqualFold(moderators[i], s) {
				return true
			}
		}
		return false
	}
	return owner != "" && strings.EqualFold(owner, s)
}

func (e Evaluator) applyRoutingMatrixTip(res *Result, sender, addr string, req Requested) {
	e.applySingleInternalCounts(res, req)
	if !req.Has(TipDeliveryRestriction) {
		return
	}
	rd, ok := e.Accounts.(routingRuleDir)
	if !ok {
		return
	}
	dom := directory.AddressDomain(addr)
	rules, err := rd.ListActiveRecipientRoutingRulesForDomain(dom)
	if err != nil || len(rules) == 0 {
		return
	}
	matches := routingmatrix.Evaluate(rules, routingmatrix.EvalInput{
		Recipient:  addr,
		Sender:     sender,
		IsExisting: false,
	})
	for i := range matches {
		tt := matches[i].Rule.TargetType
		if tt == directory.RoutingTargetReject || tt == directory.RoutingTargetDrop {
			v := true
			res.DeliveryRestricted = &v
			return
		}
	}
}

func (e Evaluator) applyTransportPolicyTips(res *Result, sender, addr string, req Requested, rules []directory.TransportRule, resolver transportrule.DomainResolver) {
	if len(rules) == 0 || (!req.Has(TipDeliveryRestriction) && !req.Has(TipModerationStatus)) {
		return
	}
	ev, err := transportrule.Evaluate(rules, transportrule.EvalInput{
		Sender:     sender,
		Recipients: []string{addr},
		AuthUser:   sender,
		Resolver:   resolver,
	})
	if err != nil {
		return
	}
	if req.Has(TipDeliveryRestriction) && (len(ev.Blocked) > 0 || len(ev.Dropped) > 0) {
		v := true
		res.DeliveryRestricted = &v
	}
	if req.Has(TipModerationStatus) && len(ev.Moderated) > 0 {
		v := true
		res.IsModerated = &v
	}
}

func (e Evaluator) applySingleInternalCounts(res *Result, req Requested) {
	if req.Has(TipTotalMemberCount) {
		t := 1
		res.TotalMemberCount = &t
	}
	if req.Has(TipExternalMemberCount) {
		ext := 0
		res.ExternalMemberCount = &ext
	}
}

func (e Evaluator) applyExternalCounts(res *Result, req Requested) {
	if req.Has(TipTotalMemberCount) {
		t := 1
		res.TotalMemberCount = &t
	}
	if req.Has(TipExternalMemberCount) {
		ext := 1
		res.ExternalMemberCount = &ext
	}
}

func canonicalOr(canonical, fallback string) string {
	if canonical != "" {
		return canonical
	}
	return fallback
}
