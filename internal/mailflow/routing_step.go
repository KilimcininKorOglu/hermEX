package mailflow

import (
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

type resolvedRecipient struct {
	Original     string
	Kind         string
	AliasFrom    string
	DynamicGroup bool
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
		rr.ExtTargets = []string{addr}
		return rr
	}
	lookup := addr
	if targetDom, isAlias := aliasMap[dom]; isAlias {
		rr.AliasFrom = dom
		if at := strings.LastIndexByte(addr, '@'); at > 0 {
			lookup = addr[:at+1] + targetDom
			rr.Notes = append(rr.Notes, "domain alias "+dom+" -> "+targetDom)
		}
	}
	if s.tryResolveMList(&rr, addr, lookup, dynamicSet) {
		return rr
	}
	if s.tryResolveMailbox(&rr, addr) {
		return rr
	}
	if s.tryResolveCatchAllOrSplit(&rr, addr, dom) {
		return rr
	}
	rr.Kind = "reject"
	rr.Notes = append(rr.Notes, "550 5.1.1 unknown local recipient")
	return rr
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
	for i := range members {
		s.appendExpandedMember(rr, members[i])
	}
	return true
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
