package journal

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
)

// DomainResolver maps a mail domain to its tenant domain and organization IDs.
type DomainResolver interface {
	ResolveDomain(domain string) (domainID, orgID int64, isLocal bool, err error)
}

// EvalContext describes a single message transaction evaluated against active
// compliance journal rules.
type EvalContext struct {
	Sender     string
	Recipients []string
	Raw        []byte
	Now        time.Time
}

type domainScopeMeta struct {
	domainID int64
	orgID    int64
	isLocal  bool
}

type evaluatedTraffic struct {
	sender         string
	recipients     []string
	localDomains   map[int64]bool
	localOrgs      map[int64]bool
	senderLocal    bool
	allRcptsLocal  bool
	anyRcptMissing bool
}

// MatchJournalRules evaluates enabled rules in order (global -> org -> domain),
// enforces loop prevention (skipping journal reports and self-targeted rules),
// and deduplicates matched targets by JournalEmail.
func MatchJournalRules(rules []directory.JournalRule, resolver DomainResolver, ctx EvalContext) ([]directory.JournalRule, error) {
	if len(rules) == 0 || IsJournalReport(ctx.Raw) {
		return nil, nil
	}
	traffic, err := analyzeTraffic(resolver, ctx.Sender, ctx.Recipients)
	if err != nil {
		return nil, err
	}

	seenEmail := map[string]bool{}
	var matched []directory.JournalRule
	for i := range rules {
		r := rules[i]
		if !r.Enabled {
			continue
		}
		target := strings.ToLower(strings.TrimSpace(r.JournalEmail))
		if target == "" || seenEmail[target] {
			continue
		}
		if ruleTargetsParticipant(target, traffic) {
			continue
		}
		if !ruleMatchesTraffic(r, traffic) {
			continue
		}
		seenEmail[target] = true
		matched = append(matched, r)
	}
	return matched, nil
}

func analyzeTraffic(resolver DomainResolver, sender string, recipients []string) (evaluatedTraffic, error) {
	tr := evaluatedTraffic{
		sender:        strings.ToLower(strings.TrimSpace(sender)),
		recipients:    make([]string, 0, len(recipients)),
		localDomains:  map[int64]bool{},
		localOrgs:     map[int64]bool{},
		allRcptsLocal: len(recipients) > 0,
	}
	cache := map[string]domainScopeMeta{}

	senderDom := addrDomain(tr.sender)
	if senderDom != "" {
		meta, err := lookupDomainCached(resolver, cache, senderDom)
		if err != nil {
			return evaluatedTraffic{}, err
		}
		tr.senderLocal = meta.isLocal
		recordLocalScope(&tr, meta)
	}

	for i := range recipients {
		addr := strings.ToLower(strings.TrimSpace(recipients[i]))
		if addr == "" {
			continue
		}
		tr.recipients = append(tr.recipients, addr)
		meta, err := lookupDomainCached(resolver, cache, addrDomain(addr))
		if err != nil {
			return evaluatedTraffic{}, err
		}
		if !meta.isLocal {
			tr.allRcptsLocal = false
			tr.anyRcptMissing = true
			continue
		}
		recordLocalScope(&tr, meta)
	}
	return tr, nil
}

func lookupDomainCached(resolver DomainResolver, cache map[string]domainScopeMeta, domain string) (domainScopeMeta, error) {
	if domain == "" || resolver == nil {
		return domainScopeMeta{}, nil
	}
	if m, ok := cache[domain]; ok {
		return m, nil
	}
	domID, orgID, isLocal, err := resolver.ResolveDomain(domain)
	if err != nil {
		return domainScopeMeta{}, err
	}
	m := domainScopeMeta{domainID: domID, orgID: orgID, isLocal: isLocal}
	cache[domain] = m
	return m, nil
}

func recordLocalScope(tr *evaluatedTraffic, meta domainScopeMeta) {
	if !meta.isLocal {
		return
	}
	if meta.domainID > 0 {
		tr.localDomains[meta.domainID] = true
	}
	if meta.orgID > 0 {
		tr.localOrgs[meta.orgID] = true
	}
}

func ruleTargetsParticipant(targetEmail string, tr evaluatedTraffic) bool {
	if tr.sender == targetEmail {
		return true
	}
	return slices.Contains(tr.recipients, targetEmail)
}

func ruleMatchesTraffic(r directory.JournalRule, tr evaluatedTraffic) bool {
	if !ruleScopeInTraffic(r, tr) {
		return false
	}
	if !ruleTrafficScopeMatches(r.JournalScope, tr) {
		return false
	}
	return ruleFilterMatches(r.RecipientFilter, tr)
}

func ruleScopeInTraffic(r directory.JournalRule, tr evaluatedTraffic) bool {
	switch r.ScopeType {
	case directory.RuleScopeGlobal, "":
		return true
	case directory.RuleScopeOrg:
		return tr.localOrgs[r.ScopeID]
	case directory.RuleScopeDomain:
		return tr.localDomains[r.ScopeID]
	default:
		return false
	}
}

func ruleTrafficScopeMatches(journalScope string, tr evaluatedTraffic) bool {
	internalOnly := tr.senderLocal && tr.allRcptsLocal && len(tr.recipients) > 0
	switch journalScope {
	case directory.JournalScopeAll, "":
		return true
	case directory.JournalScopeInternal:
		return internalOnly
	case directory.JournalScopeExternal:
		return !internalOnly
	default:
		return false
	}
}

func ruleFilterMatches(filter string, tr evaluatedTraffic) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	if participantMatches(tr.sender, f) {
		return true
	}
	for i := range tr.recipients {
		if participantMatches(tr.recipients[i], f) {
			return true
		}
	}
	return false
}

func participantMatches(addr, filter string) bool {
	if addr == "" {
		return false
	}
	if strings.ContainsRune(filter, '@') {
		return addr == filter
	}
	return addrDomain(addr) == filter
}

func addrDomain(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at+1 >= len(addr) {
		return ""
	}
	return addr[at+1:]
}
