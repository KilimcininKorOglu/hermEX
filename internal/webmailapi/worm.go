package webmailapi

import (
	"time"

	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/objectstore"
)

type wormArchiveStore interface {
	ListActiveWORMPolicies() ([]directory.WORMPolicy, error)
	DomainScope(domain string) (domainID, orgID int64, found bool, err error)
	EnqueueWORMItem(in directory.WORMQueueItem) (int64, error)
	HasActiveUserLegalHold(emails []string, nowUnix int64) (bool, error)
}

func (s *Server) enqueueWebmailArchiveWORM(user string, dst *objectstore.Store, dstFID int64, dstUID uint32) {
	ws, ok := s.auth.(wormArchiveStore)
	if !ok {
		return
	}
	policies, err := ws.ListActiveWORMPolicies()
	if err != nil || len(policies) == 0 {
		return
	}
	domID, orgID, found, dErr := ws.DomainScope(directory.AddressDomain(user))
	if dErr != nil || !found {
		return
	}
	raw, rErr := dst.GetMessageRaw(dstFID, dstUID)
	if rErr != nil || len(raw) == 0 {
		return
	}
	subject := extractHeaderValue(raw, "Subject")
	msgID := extractHeaderValue(raw, "Message-ID")
	seen := map[int64]bool{}
	for i := range policies {
		pol := policies[i]
		if !webmailWORMPolicyApplies(pol, domID, orgID, seen) {
			continue
		}
		seen[pol.TargetID] = true
		enqueueOneWebmailArchiveWORM(ws, pol, domID, orgID, user, subject, msgID, raw)
	}
}

func webmailWORMPolicyApplies(pol directory.WORMPolicy, domID, orgID int64, seen map[int64]bool) bool {
	if !pol.Enabled || seen[pol.TargetID] {
		return false
	}
	if pol.SourceType != directory.WORMSourceArchive && pol.SourceType != directory.WORMSourceBoth {
		return false
	}
	return webmailWORMScopeMatches(pol, domID, orgID)
}

func enqueueOneWebmailArchiveWORM(ws wormArchiveStore, pol directory.WORMPolicy, domID, orgID int64, user, subject, msgID string, raw []byte) {
	hold := false
	if pol.AutoLegalHold {
		if h, hErr := ws.HasActiveUserLegalHold([]string{user}, time.Now().UTC().Unix()); hErr == nil {
			hold = h
		}
	}
	if _, eErr := ws.EnqueueWORMItem(directory.WORMQueueItem{
		PolicyID:   pol.ID,
		TargetID:   pol.TargetID,
		SourceType: directory.WORMSourceArchive,
		ScopeType:  pol.ScopeType,
		ScopeID:    pol.ScopeID,
		DomainID:   domID,
		OrgID:      orgID,
		Sender:     user,
		Recipients: []string{user},
		Subject:    subject,
		MessageID:  msgID,
		RawEML:     raw,
		LegalHold:  hold,
	}); eErr != nil {
		logError("worm-archive-enqueue", eErr, logging.Fields{"user": user, "policy_id": pol.ID})
	}
}

func webmailWORMScopeMatches(pol directory.WORMPolicy, domID, orgID int64) bool {
	switch pol.ScopeType {
	case directory.RuleScopeGlobal, "":
		return true
	case directory.RuleScopeOrg:
		return pol.ScopeID == orgID
	case directory.RuleScopeDomain:
		return pol.ScopeID == domID
	default:
		return false
	}
}
