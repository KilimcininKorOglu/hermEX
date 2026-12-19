package mta

import (
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/journal"
	"hermex/internal/logging"
	hermexmime "hermex/internal/mime"
)

type wormJournalStore interface {
	ListActiveWORMPolicies() ([]directory.WORMPolicy, error)
	EnqueueWORMItem(in directory.WORMQueueItem) (int64, error)
	HasActiveUserLegalHold(emails []string, nowUnix int64) (bool, error)
}

func dispatchWORMJournal(cfg *journalConfig, sender string, raw []byte, rcpts []journal.JournalRecipient, received time.Time) {
	if cfg == nil || cfg.dir == nil || len(raw) == 0 || len(rcpts) == 0 || journal.IsJournalReport(raw) {
		return
	}
	ws, ok := cfg.dir.(wormJournalStore)
	if !ok {
		return
	}
	policies, err := ws.ListActiveWORMPolicies()
	if err != nil || len(policies) == 0 {
		return
	}
	addrs := make([]string, len(rcpts))
	for i := range rcpts {
		addrs[i] = rcpts[i].Address
	}
	traffic := analyzeWORMTraffic(cfg.dir, sender, addrs)
	subj, msgID := extractWORMMeta(raw)
	participants := append([]string{strings.ToLower(strings.TrimSpace(sender))}, addrs...)
	enqueueMatchedWORMJournal(cfg.logger, ws, policies, traffic, sender, addrs, subj, msgID, raw, participants, received)
}

type wormTraffic struct {
	sender       string
	recipients   []string
	senderLocal  bool
	allRcptLocal bool
	domainIDs    map[int64]bool
	orgIDs       map[int64]bool
	firstDomID   int64
	firstOrgID   int64
}

func analyzeWORMTraffic(dir JournalDirectory, sender string, rcpts []string) wormTraffic {
	tr := wormTraffic{
		sender:       strings.ToLower(strings.TrimSpace(sender)),
		recipients:   rcpts,
		allRcptLocal: len(rcpts) > 0,
		domainIDs:    map[int64]bool{},
		orgIDs:       map[int64]bool{},
	}
	if domID, orgID, ok, err := dir.DomainScope(domainPart(tr.sender)); err == nil && ok {
		tr.senderLocal = true
		addWORMScope(&tr, domID, orgID)
	}
	for i := range rcpts {
		domID, orgID, ok, err := dir.DomainScope(domainPart(rcpts[i]))
		if err != nil || !ok {
			tr.allRcptLocal = false
			continue
		}
		addWORMScope(&tr, domID, orgID)
	}
	return tr
}

func addWORMScope(tr *wormTraffic, domID, orgID int64) {
	if domID > 0 {
		tr.domainIDs[domID] = true
		if tr.firstDomID == 0 {
			tr.firstDomID = domID
		}
	}
	if orgID > 0 {
		tr.orgIDs[orgID] = true
		if tr.firstOrgID == 0 {
			tr.firstOrgID = orgID
		}
	}
}

func enqueueMatchedWORMJournal(logger *logging.Logger, ws wormJournalStore, policies []directory.WORMPolicy, tr wormTraffic, sender string, addrs []string, subj, msgID string, raw []byte, participants []string, received time.Time) {
	seenTargets := map[int64]bool{}
	heldChecked := false
	heldActive := false
	for i := range policies {
		pol := policies[i]
		if !pol.Enabled || (pol.SourceType != directory.WORMSourceJournaling && pol.SourceType != directory.WORMSourceBoth) {
			continue
		}
		if seenTargets[pol.TargetID] || !wormPolicyMatchesTraffic(pol, tr) {
			continue
		}
		seenTargets[pol.TargetID] = true
		hold := false
		if pol.AutoLegalHold {
			if !heldChecked {
				h, hErr := ws.HasActiveUserLegalHold(participants, received.UTC().Unix())
				heldActive = hErr == nil && h
				heldChecked = true
			}
			hold = heldActive
		}
		enqueueOneWORMJournal(logger, ws, pol, tr, sender, addrs, subj, msgID, raw, hold)
	}
}

func enqueueOneWORMJournal(logger *logging.Logger, ws wormJournalStore, pol directory.WORMPolicy, tr wormTraffic, sender string, addrs []string, subj, msgID string, raw []byte, hold bool) {
	if _, err := ws.EnqueueWORMItem(directory.WORMQueueItem{
		PolicyID:   pol.ID,
		TargetID:   pol.TargetID,
		SourceType: directory.WORMSourceJournaling,
		ScopeType:  pol.ScopeType,
		ScopeID:    pol.ScopeID,
		DomainID:   tr.firstDomID,
		OrgID:      tr.firstOrgID,
		Sender:     sender,
		Recipients: addrs,
		Subject:    subj,
		MessageID:  msgID,
		RawEML:     raw,
		LegalHold:  hold,
	}); err != nil && logger != nil {
		logger.Emit(logging.Event{
			Level:     logging.LevelError,
			Subsystem: logging.MTA,
			Name:      "worm.enqueue_fail",
			Err:       err.Error(),
		})
	}
}

func wormPolicyMatchesTraffic(pol directory.WORMPolicy, tr wormTraffic) bool {
	if !wormPolicyScopeMatches(pol, tr) {
		return false
	}
	internal := tr.senderLocal && tr.allRcptLocal
	if pol.JournalScope == directory.JournalScopeInternal && !internal {
		return false
	}
	if pol.JournalScope == directory.JournalScopeExternal && internal {
		return false
	}
	return wormPolicyFilterMatches(pol.RecipientFilter, tr.sender, tr.recipients)
}

func wormPolicyScopeMatches(pol directory.WORMPolicy, tr wormTraffic) bool {
	switch pol.ScopeType {
	case directory.RuleScopeGlobal, "":
		return true
	case directory.RuleScopeOrg:
		return tr.orgIDs[pol.ScopeID]
	case directory.RuleScopeDomain:
		return tr.domainIDs[pol.ScopeID]
	default:
		return false
	}
}

func wormPolicyFilterMatches(filter, sender string, rcpts []string) bool {
	f := strings.ToLower(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	if wormAddrMatches(sender, f) {
		return true
	}
	return slices.ContainsFunc(rcpts, func(a string) bool { return wormAddrMatches(a, f) })
}

func wormAddrMatches(addr, filter string) bool {
	low := strings.ToLower(strings.TrimSpace(addr))
	if low == "" {
		return false
	}
	if strings.ContainsRune(filter, '@') {
		return low == filter
	}
	return domainPart(low) == filter
}

func extractWORMMeta(raw []byte) (subj, msgID string) {
	env, err := hermexmime.ParseEnvelope(raw)
	if err == nil && env != nil {
		return strings.TrimSpace(env.Subject), strings.TrimSpace(env.MessageID)
	}
	part := hermexmime.ParseStructure(raw)
	if part == nil {
		return "", ""
	}
	hdr := part.Header()
	return strings.TrimSpace(hdr.Get("Subject")), strings.TrimSpace(hdr.Get("Message-ID"))
}
