package mrm

import (
	"strings"
	"time"

	"hermex/internal/directory"
	"hermex/internal/objectstore"
)

func (r *Runner) enqueueArchiveWORM(st *objectstore.Store, tgt directory.MRMTargetMailbox, fid int64, uid uint32, run *directory.MRMRun) {
	raw, err := st.GetMessageRaw(fid, uid)
	if err != nil || len(raw) == 0 {
		return
	}
	policies, err := r.dir.ListActiveWORMPolicies()
	if err != nil || len(policies) == 0 {
		return
	}
	dom := addressDomainMRM(tgt.Username)
	domID, orgID, found, dErr := r.dir.DomainScope(dom)
	if dErr != nil || !found {
		return
	}
	seen := map[int64]bool{}
	for i := range policies {
		pol := policies[i]
		if !mrmWORMPolicyApplies(pol, domID, orgID, seen) {
			continue
		}
		seen[pol.TargetID] = true
		r.enqueueOneArchiveWORM(pol, domID, orgID, tgt.Username, raw, run)
	}
}

func mrmWORMPolicyApplies(pol directory.WORMPolicy, domID, orgID int64, seen map[int64]bool) bool {
	if !pol.Enabled || seen[pol.TargetID] {
		return false
	}
	if pol.SourceType != directory.WORMSourceArchive && pol.SourceType != directory.WORMSourceBoth {
		return false
	}
	return mrmWORMScopeMatches(pol, domID, orgID)
}

func (r *Runner) enqueueOneArchiveWORM(pol directory.WORMPolicy, domID, orgID int64, user string, raw []byte, run *directory.MRMRun) {
	hold := false
	if pol.AutoLegalHold {
		if h, err := r.dir.HasActiveUserLegalHold([]string{user}, time.Now().UTC().Unix()); err == nil {
			hold = h
		}
	}
	if _, err := r.dir.EnqueueWORMItem(directory.WORMQueueItem{
		PolicyID:   pol.ID,
		TargetID:   pol.TargetID,
		SourceType: directory.WORMSourceArchive,
		ScopeType:  pol.ScopeType,
		ScopeID:    pol.ScopeID,
		DomainID:   domID,
		OrgID:      orgID,
		Sender:     user,
		Recipients: []string{user},
		RawEML:     raw,
		LegalHold:  hold,
	}); err != nil {
		r.recordErr(run, err)
	}
}

func mrmWORMScopeMatches(pol directory.WORMPolicy, domID, orgID int64) bool {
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

func addressDomainMRM(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 || at+1 >= len(addr) {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[at+1:]))
}
