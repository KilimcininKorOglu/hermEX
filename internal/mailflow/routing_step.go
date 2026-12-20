package mailflow

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/routingmatrix"
)

type resolvedRecipient struct {
	Original     string
	Kind         string
	AliasFrom    string
	DynamicGroup bool
	Moderated    bool
	RoutingRule  string
	TargetFolder string
	LocalTargets []localTarget
	ExtTargets   []string
	SplitHost    string
	Notes        []string
}

type localTarget struct {
	Address string
	Maildir string
	Canon   string
}

func (s *simState) runRoutingStep() {
	dynamicSet := s.loadDynamicListSet()
	aliasMap := s.loadAliasDomainMap()
	step := StepResult{Stage: "routing", Status: "ok"}
	items := make([]map[string]any, 0, len(s.msg.Recipients))
	for i := range s.msg.Recipients {
		rr := s.resolveOneRecipient(s.msg.Recipients[i], dynamicSet, aliasMap)
		s.routes = append(s.routes, rr)
		items = append(items, map[string]any{
			"address":       rr.Original,
			"kind":          rr.Kind,
			"alias_from":    rr.AliasFrom,
			"dynamic_group": rr.DynamicGroup,
			"moderated":     rr.Moderated,
			"routing_rule":  rr.RoutingRule,
			"target_folder": rr.TargetFolder,
			"local_count":   len(rr.LocalTargets),
			"ext_targets":   rr.ExtTargets,
			"split_host":    rr.SplitHost,
			"notes":         rr.Notes,
		})
		if rr.Kind == "reject" {
			step.Status = "warn"
		}
	}
	step.Summary = fmt.Sprintf("resolved %d recipient(s)", len(s.routes))
	step.Details = map[string]any{"routes": items}
	s.resp.Steps = append(s.resp.Steps, step)
}

func (s *simState) loadDynamicListSet() map[string]bool {
	out := map[string]bool{}
	lists, err := s.deps.Dir.ListMLists()
	if err != nil {
		return out
	}
	for i := range lists {
		if lists[i].ListType == directory.MListTypeDynamic {
			out[strings.ToLower(strings.TrimSpace(lists[i].Listname))] = true
		}
	}
	return out
}

func (s *simState) loadAliasDomainMap() map[string]string {
	out := map[string]string{}
	aliases, err := s.deps.Dir.ListDomainAliases()
	if err != nil {
		return out
	}
	for i := range aliases {
		if aliases[i].Status == 0 {
			out[strings.ToLower(strings.TrimSpace(aliases[i].AliasDomain))] = strings.ToLower(strings.TrimSpace(aliases[i].TargetDomain))
		}
	}
	return out
}

func (s *simState) resolveOneRecipient(addr string, dynamicSet map[string]bool, aliasMap map[string]string) resolvedRecipient {
	rr := resolvedRecipient{Original: addr, Kind: "external"}
	dom := addrDomain(addr)
	isLocal, err := s.deps.Dir.IsLocalDomain(dom)
	if err != nil || !isLocal {
		if !s.tryApplyRoutingMatrix(&rr, addr, dom, false) {
			rr.ExtTargets = []string{addr}
		}
		return rr
	}
	s.resolveLocalRecipient(&rr, addr, dom, dynamicSet, aliasMap)
	return rr
}

func (s *simState) resolveLocalRecipient(rr *resolvedRecipient, addr, dom string, dynamicSet map[string]bool, aliasMap map[string]string) {
	lookup := applyDomainAliasHint(rr, addr, dom, aliasMap)
	if s.tryResolveMList(rr, addr, lookup, dynamicSet) {
		return
	}
	if s.tryResolveMailbox(rr, addr) {
		if rr.Kind == "mailbox" || rr.Kind == "alias" {
			s.tryApplyRoutingMatrix(rr, addr, dom, true)
		}
		return
	}
	if s.tryApplyRoutingMatrix(rr, addr, dom, false) || s.tryResolveCatchAllOrSplit(rr, addr, dom) {
		return
	}
	rr.Kind = "reject"
	rr.Notes = append(rr.Notes, "550 5.1.1 unknown local recipient")
}

func applyDomainAliasHint(rr *resolvedRecipient, addr, dom string, aliasMap map[string]string) string {
	targetDom, isAlias := aliasMap[dom]
	if !isAlias {
		return addr
	}
	rr.AliasFrom = dom
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 {
		return addr
	}
	rr.Notes = append(rr.Notes, "domain alias "+dom+" -> "+targetDom)
	return addr[:at+1] + targetDom
}

func (s *simState) tryApplyRoutingMatrix(rr *resolvedRecipient, addr, dom string, isExisting bool) bool {
	rules, err := s.deps.Dir.ListActiveRecipientRoutingRulesForDomain(dom)
	if err != nil || len(rules) == 0 {
		return false
	}
	matches := routingmatrix.Evaluate(rules, routingmatrix.EvalInput{
		Recipient:  addr,
		Sender:     s.msg.Sender,
		IsExisting: isExisting,
	})
	if len(matches) == 0 {
		return false
	}
	if !isExisting || matches[0].Rule.DeliveryMode != directory.RoutingDeliveryCopy {
		rr.LocalTargets = nil
		rr.ExtTargets = nil
	}
	for i := range matches {
		s.applySimMatrixMatch(rr, matches[i])
	}
	return true
}

func (s *simState) applySimMatrixMatch(rr *resolvedRecipient, m routingmatrix.MatchResult) {
	rr.RoutingRule = m.Rule.Name
	if m.ExpandedFolder != "" {
		rr.TargetFolder = m.ExpandedFolder
	}
	switch m.Rule.TargetType {
	case directory.RoutingTargetMailbox:
		rr.Kind = "routing_matrix"
		if path, _, ok := s.deps.Dir.ResolveRoute(m.Rule.TargetValue); ok {
			rr.LocalTargets = append(rr.LocalTargets, localTarget{Address: rr.Original, Maildir: path, Canon: m.Rule.TargetValue})
		}
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> mailbox "+m.Rule.TargetValue)
	case directory.RoutingTargetMList:
		rr.Kind = "routing_matrix"
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> mlist "+m.Rule.TargetValue)
	case directory.RoutingTargetInboundWebhook:
		rr.Kind = "routing_matrix"
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> inbound webhook "+m.Rule.TargetValue)
	case directory.RoutingTargetRelay:
		rr.Kind = "routing_matrix"
		rr.ExtTargets = append(rr.ExtTargets, m.Rule.TargetValue)
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> relay "+m.Rule.TargetValue)
	case directory.RoutingTargetReject:
		rr.Kind = "reject"
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> reject: "+m.Rule.RejectReason)
	case directory.RoutingTargetDrop:
		rr.Kind = "drop"
		rr.Notes = append(rr.Notes, "routing rule "+m.Rule.Name+" -> drop")
	}
}

func (s *simState) tryResolveMList(rr *resolvedRecipient, addr, lookup string, dynamicSet map[string]bool) bool {
	members, res, err := s.deps.Dir.ExpandMList(addr, s.msg.Sender)
	if err != nil || res == directory.MListNone {
		return false
	}
	rr.DynamicGroup = dynamicSet[strings.ToLower(lookup)]
	if res != directory.MListOK {
		rr.Kind = "reject"
		rr.Notes = append(rr.Notes, fmt.Sprintf("distribution list policy denied sender (result=%d)", res))
		return true
	}
	rr.Kind = "mlist"
	if rr.DynamicGroup {
		rr.Kind = "dynamic_group"
	}
	s.checkSimulatedListModeration(rr, addr)
	for i := range members {
		s.appendExpandedMember(rr, members[i])
	}
	return true
}

type mlistModerationReader interface {
	GetMListModeration(listAddr string) (directory.MListModerationInfo, bool, error)
}

func (s *simState) checkSimulatedListModeration(rr *resolvedRecipient, addr string) {
	mr, ok := s.deps.Dir.(mlistModerationReader)
	if !ok {
		return
	}
	info, found, err := mr.GetMListModeration(addr)
	if err != nil || !found || !info.Enabled {
		return
	}
	sender := strings.ToLower(strings.TrimSpace(s.msg.Sender))
	if len(info.Moderators) > 0 {
		for i := range info.Moderators {
			if strings.EqualFold(info.Moderators[i], sender) {
				return
			}
		}
	} else if info.Owner != "" && strings.EqualFold(info.Owner, sender) {
		return
	}
	rr.Moderated = true
	rr.Notes = append(rr.Notes, "distribution list moderation enabled")
}

func (s *simState) appendExpandedMember(rr *resolvedRecipient, member string) {
	path, _, ok := s.deps.Dir.ResolveRoute(member)
	if !ok {
		rr.ExtTargets = append(rr.ExtTargets, member)
		return
	}
	canon, found := s.deps.Dir.CanonicalAccount(member)
	if !found {
		canon = member
	}
	rr.LocalTargets = append(rr.LocalTargets, localTarget{Address: member, Maildir: path, Canon: canon})
}

func (s *simState) tryResolveMailbox(rr *resolvedRecipient, addr string) bool {
	path, _, ok := s.deps.Dir.ResolveRoute(addr)
	if !ok {
		return false
	}
	canon, found := s.deps.Dir.CanonicalAccount(addr)
	if !found {
		canon = addr
	}
	rr.Kind = "mailbox"
	if !strings.EqualFold(canon, addr) && rr.AliasFrom == "" {
		rr.Kind = "alias"
	}
	if s.applySimulatedForward(rr, addr) {
		return true
	}
	rr.LocalTargets = append(rr.LocalTargets, localTarget{Address: addr, Maildir: path, Canon: canon})
	return true
}

func (s *simState) applySimulatedForward(rr *resolvedRecipient, addr string) bool {
	fwd, hasFwd, err := s.deps.Dir.GetForward(addr)
	if err != nil || !hasFwd || fwd.Destination == "" {
		return false
	}
	if fwd.ExpiresAt > 0 && fwd.ExpiresAt <= time.Now().UTC().Unix() {
		return false
	}
	note := "forward to " + fwd.Destination
	if fwd.ExpiresAt > 0 {
		note += " (expires " + time.Unix(fwd.ExpiresAt, 0).UTC().Format(time.RFC3339) + ")"
	}
	rr.Notes = append(rr.Notes, note)
	rr.ExtTargets = append(rr.ExtTargets, fwd.Destination)
	if fwd.Type == directory.ForwardRedirect {
		rr.Kind = "forward_redirect"
		return true
	}
	rr.Kind = "forward_cc"
	return false
}

func (s *simState) tryResolveCatchAllOrSplit(rr *resolvedRecipient, addr, dom string) bool {
	if path, ok := s.deps.Dir.ResolveCatchAll(addr); ok {
		rr.Kind = "catchall"
		rr.Notes = append(rr.Notes, "routed via domain catch-all")
		rr.LocalTargets = append(rr.LocalTargets, localTarget{Address: addr, Maildir: path, Canon: addr})
		return true
	}
	if host, err := s.deps.Dir.SplitRelayHost(dom); err == nil && strings.TrimSpace(host) != "" {
		rr.Kind = "split_domain"
		rr.SplitHost = host
		rr.ExtTargets = append(rr.ExtTargets, addr)
		rr.Notes = append(rr.Notes, "routed to split-domain relay "+host)
		return true
	}
	return false
}
