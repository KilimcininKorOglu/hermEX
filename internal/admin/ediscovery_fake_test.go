package admin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (f *fakeDir) ensureEDiscState() {
	if f.ediscCases == nil {
		f.ediscCases = map[int64]directory.EDiscoveryCase{}
	}
	if f.ediscCustodians == nil {
		f.ediscCustodians = map[int64][]directory.EDiscoveryCustodian{}
	}
	if f.ediscHolds == nil {
		f.ediscHolds = map[int64]directory.EDiscoveryHold{}
	}
	if f.ediscSearches == nil {
		f.ediscSearches = map[int64]directory.EDiscoverySearch{}
	}
	if f.ediscExports == nil {
		f.ediscExports = map[int64]directory.EDiscoveryExport{}
	}
	if !f.ediscSettingsSet {
		f.ediscSettings = directory.EDiscoverySettings{
			ExportTTLHours:     directory.DefaultEDiscoveryTTLHours,
			MaxConcurrentJobs:  directory.DefaultEDiscoveryMaxJobs,
			MaxExportSizeMB:    directory.DefaultEDiscoveryMaxSizeMB,
			DefaultPSTSplitMB:  directory.DefaultEDiscoveryPSTSplit,
			MaxSearchMailboxes: directory.DefaultEDiscoveryMaxMboxes,
		}
		f.ediscSettingsSet = true
	}
}

func (f *fakeDir) ListEDiscoveryCases() ([]directory.EDiscoveryCase, error) {
	f.ensureEDiscState()
	out := make([]directory.EDiscoveryCase, 0, len(f.ediscCases))
	for _, c := range f.ediscCases {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeDir) GetEDiscoveryCase(id int64) (directory.EDiscoveryCase, bool, error) {
	f.ensureEDiscState()
	c, ok := f.ediscCases[id]
	return c, ok, nil
}

func (f *fakeDir) CreateEDiscoveryCase(c directory.EDiscoveryCase) (int64, error) {
	f.ensureEDiscState()
	if strings.TrimSpace(c.Name) == "" {
		return 0, fmt.Errorf("name required")
	}
	f.ediscSeq++
	c.ID = f.ediscSeq
	c.Status = directory.EDiscoveryCaseActive
	c.CreatedAt = time.Now().Unix()
	c.UpdatedAt = c.CreatedAt
	f.ediscCases[c.ID] = c
	return c.ID, nil
}

func (f *fakeDir) UpdateEDiscoveryCase(c directory.EDiscoveryCase) (bool, error) {
	f.ensureEDiscState()
	cur, ok := f.ediscCases[c.ID]
	if !ok {
		return false, nil
	}
	cur.Name = c.Name
	cur.CaseNumber = c.CaseNumber
	cur.Description = c.Description
	cur.UpdatedAt = time.Now().Unix()
	f.ediscCases[c.ID] = cur
	return true, nil
}

func (f *fakeDir) SetEDiscoveryCaseStatus(id int64, status, actor string) (bool, error) {
	f.ensureEDiscState()
	cur, ok := f.ediscCases[id]
	if !ok {
		return false, nil
	}
	cur.Status = status
	if status == directory.EDiscoveryCaseClosed {
		cur.ClosedBy = actor
		cur.ClosedAt = time.Now().Unix()
	} else {
		cur.ClosedBy = ""
		cur.ClosedAt = 0
	}
	f.ediscCases[id] = cur
	return true, nil
}

func (f *fakeDir) DeleteEDiscoveryCase(id int64) (bool, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscCases[id]; !ok {
		return false, nil
	}
	delete(f.ediscCases, id)
	delete(f.ediscCustodians, id)
	return true, nil
}

func (f *fakeDir) ListEDiscoveryCustodians(caseID int64) ([]directory.EDiscoveryCustodian, error) {
	f.ensureEDiscState()
	return append([]directory.EDiscoveryCustodian(nil), f.ediscCustodians[caseID]...), nil
}

func (f *fakeDir) AddEDiscoveryCustodian(c directory.EDiscoveryCustodian) (int64, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscCases[c.CaseID]; !ok {
		return 0, fmt.Errorf("case %d not found", c.CaseID)
	}
	f.ediscSeq++
	c.ID = f.ediscSeq
	c.CreatedAt = time.Now().Unix()
	f.ediscCustodians[c.CaseID] = append(f.ediscCustodians[c.CaseID], c)
	return c.ID, nil
}

func (f *fakeDir) RemoveEDiscoveryCustodian(caseID, custodianID int64) (bool, error) {
	f.ensureEDiscState()
	list := f.ediscCustodians[caseID]
	for i := range list {
		if list[i].ID == custodianID {
			f.ediscCustodians[caseID] = append(list[:i], list[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) ListEDiscoveryHolds(caseID int64) ([]directory.EDiscoveryHold, error) {
	f.ensureEDiscState()
	var out []directory.EDiscoveryHold
	for _, h := range f.ediscHolds {
		if caseID <= 0 || (h.CaseID != nil && *h.CaseID == caseID) {
			out = append(out, h)
		}
	}
	return out, nil
}

func (f *fakeDir) GetEDiscoveryHold(id int64) (directory.EDiscoveryHold, bool, error) {
	f.ensureEDiscState()
	h, ok := f.ediscHolds[id]
	return h, ok, nil
}

func (f *fakeDir) GetEDiscoveryHoldByGUID(guid string) (directory.EDiscoveryHold, bool, error) {
	f.ensureEDiscState()
	for _, h := range f.ediscHolds {
		if strings.EqualFold(h.HoldGUID, guid) {
			return h, true, nil
		}
	}
	return directory.EDiscoveryHold{}, false, nil
}

func (f *fakeDir) CreateEDiscoveryHold(h directory.EDiscoveryHold) (int64, error) {
	f.ensureEDiscState()
	if strings.TrimSpace(h.Name) == "" {
		return 0, fmt.Errorf("hold name required")
	}
	f.ediscSeq++
	h.ID = f.ediscSeq
	if h.HoldGUID == "" {
		h.HoldGUID = fmt.Sprintf("HOLD-%06d", h.ID)
	}
	h.CreatedAt = time.Now().Unix()
	h.UpdatedAt = h.CreatedAt
	f.ediscHolds[h.ID] = h
	return h.ID, nil
}

func (f *fakeDir) UpdateEDiscoveryHold(h directory.EDiscoveryHold) (bool, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscHolds[h.ID]; !ok {
		return false, nil
	}
	h.UpdatedAt = time.Now().Unix()
	f.ediscHolds[h.ID] = h
	return true, nil
}

func (f *fakeDir) DeleteEDiscoveryHold(id int64) (bool, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscHolds[id]; !ok {
		return false, nil
	}
	delete(f.ediscHolds, id)
	return true, nil
}

func (f *fakeDir) ListEDiscoverySearches(caseID int64) ([]directory.EDiscoverySearch, error) {
	f.ensureEDiscState()
	var out []directory.EDiscoverySearch
	for _, s := range f.ediscSearches {
		if caseID <= 0 || (s.CaseID != nil && *s.CaseID == caseID) {
			out = append(out, s)
		}
	}
	return out, nil
}

func (f *fakeDir) GetEDiscoverySearch(id int64) (directory.EDiscoverySearch, bool, error) {
	f.ensureEDiscState()
	s, ok := f.ediscSearches[id]
	return s, ok, nil
}

func (f *fakeDir) CreateEDiscoverySearch(s directory.EDiscoverySearch) (int64, error) {
	f.ensureEDiscState()
	if strings.TrimSpace(s.Name) == "" {
		return 0, fmt.Errorf("search name required")
	}
	f.ediscSeq++
	s.ID = f.ediscSeq
	if s.SearchGUID == "" {
		s.SearchGUID = fmt.Sprintf("SRCH-%06d", s.ID)
	}
	if s.Status == "" {
		s.Status = directory.EDiscoveryJobPending
	}
	s.CreatedAt = time.Now().Unix()
	s.UpdatedAt = s.CreatedAt
	f.ediscSearches[s.ID] = s
	return s.ID, nil
}

func (f *fakeDir) RequeueEDiscoverySearch(id int64) (bool, error) {
	f.ensureEDiscState()
	s, ok := f.ediscSearches[id]
	if !ok {
		return false, nil
	}
	s.Status = directory.EDiscoveryJobPending
	f.ediscSearches[id] = s
	return true, nil
}

func (f *fakeDir) CancelEDiscoverySearch(id int64) (bool, error) {
	f.ensureEDiscState()
	s, ok := f.ediscSearches[id]
	if !ok {
		return false, nil
	}
	s.Status = directory.EDiscoveryJobCancelled
	f.ediscSearches[id] = s
	return true, nil
}

func (f *fakeDir) DeleteEDiscoverySearch(id int64) (bool, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscSearches[id]; !ok {
		return false, nil
	}
	delete(f.ediscSearches, id)
	return true, nil
}

func (f *fakeDir) SaveEDiscoverySearchResults(s directory.EDiscoverySearch) error {
	f.ensureEDiscState()
	f.ediscSearches[s.ID] = s
	return nil
}

func (f *fakeDir) ClaimNextEDiscoverySearch(nodeID int) (directory.EDiscoverySearch, bool, error) {
	f.ensureEDiscState()
	for id, s := range f.ediscSearches {
		if s.Status == directory.EDiscoveryJobPending {
			s.Status = directory.EDiscoveryJobRunning
			s.WorkerNodeID = nodeID
			f.ediscSearches[id] = s
			return s, true, nil
		}
	}
	return directory.EDiscoverySearch{}, false, nil
}

func (f *fakeDir) ListEDiscoveryExports(caseID int64) ([]directory.EDiscoveryExport, error) {
	f.ensureEDiscState()
	var out []directory.EDiscoveryExport
	for _, e := range f.ediscExports {
		if caseID <= 0 || (e.CaseID != nil && *e.CaseID == caseID) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeDir) GetEDiscoveryExport(id int64) (directory.EDiscoveryExport, bool, error) {
	f.ensureEDiscState()
	e, ok := f.ediscExports[id]
	return e, ok, nil
}

func (f *fakeDir) CreateEDiscoveryExport(e directory.EDiscoveryExport) (int64, error) {
	f.ensureEDiscState()
	if !directory.ValidEDiscoveryExportFormat(e.Format) {
		return 0, fmt.Errorf("invalid format %q", e.Format)
	}
	f.ediscSeq++
	e.ID = f.ediscSeq
	if e.ExportGUID == "" {
		e.ExportGUID = fmt.Sprintf("EXPT-%06d", e.ID)
	}
	if e.Status == "" {
		e.Status = directory.EDiscoveryJobPending
	}
	e.CreatedAt = time.Now().Unix()
	e.UpdatedAt = e.CreatedAt
	f.ediscExports[e.ID] = e
	return e.ID, nil
}

func (f *fakeDir) DeleteEDiscoveryExport(id int64) (bool, error) {
	f.ensureEDiscState()
	if _, ok := f.ediscExports[id]; !ok {
		return false, nil
	}
	delete(f.ediscExports, id)
	return true, nil
}

func (f *fakeDir) UpdateEDiscoveryExportProgress(id, total, exported, bytesWritten int64) error {
	f.ensureEDiscState()
	e := f.ediscExports[id]
	e.ItemsTotal = total
	e.ItemsExported = exported
	e.BytesExported = bytesWritten
	f.ediscExports[id] = e
	return nil
}

func (f *fakeDir) SaveEDiscoveryExportResult(e directory.EDiscoveryExport) error {
	f.ensureEDiscState()
	f.ediscExports[e.ID] = e
	return nil
}

func (f *fakeDir) ClaimNextEDiscoveryExport(nodeID int) (directory.EDiscoveryExport, bool, error) {
	f.ensureEDiscState()
	for id, e := range f.ediscExports {
		if e.Status == directory.EDiscoveryJobPending {
			e.Status = directory.EDiscoveryJobRunning
			e.WorkerNodeID = nodeID
			f.ediscExports[id] = e
			return e, true, nil
		}
	}
	return directory.EDiscoveryExport{}, false, nil
}

func (f *fakeDir) ListExpiredEDiscoveryExports(nodeID int, now time.Time) ([]directory.EDiscoveryExport, error) {
	f.ensureEDiscState()
	var out []directory.EDiscoveryExport
	for _, e := range f.ediscExports {
		if e.Status == directory.EDiscoveryJobDone && e.WorkerNodeID == nodeID && e.ExpiresAt > 0 && e.ExpiresAt <= now.Unix() {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeDir) MarkEDiscoveryExportExpired(id int64) error {
	f.ensureEDiscState()
	e := f.ediscExports[id]
	e.Status = directory.EDiscoveryJobExpired
	e.ArtifactPath = ""
	f.ediscExports[id] = e
	return nil
}

func (f *fakeDir) ResetStaleRunningEDiscoveryJobs(_ int) (int64, error) { return 0, nil }

func (f *fakeDir) GetEDiscoverySettings() (directory.EDiscoverySettings, error) {
	f.ensureEDiscState()
	return f.ediscSettings, nil
}

func (f *fakeDir) SetEDiscoverySettings(s directory.EDiscoverySettings) error {
	f.ensureEDiscState()
	f.ediscSettings = s
	return nil
}

func (f *fakeDir) ListSearchableMailboxes(_ string, _ bool) ([]directory.SearchableMailbox, error) {
	var out []directory.SearchableMailbox
	for _, u := range f.knownUsers {
		out = append(out, directory.SearchableMailbox{
			UserID:      u.ID,
			DomainID:    u.DomainID,
			Domain:      directory.AddressDomain(u.Username),
			Email:       u.Username,
			DisplayName: u.Username,
			Maildir:     u.Maildir,
		})
	}
	return out, nil
}

func (f *fakeDir) TryLock(_ context.Context, _ string) (func(), bool, error) {
	return func() {}, true, nil
}

func (f *fakeDir) ensureQuarantineState() {
	if f.avUserPolicies == nil {
		f.avUserPolicies = map[string]string{}
	}
	if !f.avSettingsSet {
		f.avSettings = directory.AVQuarantineSettings{
			RetainDays:         directory.AVDefaultRetainDays,
			UserAVPolicy:       directory.AVUserPolicyRequestRelease,
			PhishingARFEnabled: true,
		}
		f.avSettingsSet = true
	}
	if !f.archivePolicySet {
		f.archivePolicy = directory.DefaultArchivePolicySettings()
		f.archivePolicySet = true
	}
	if f.domainArchivePolicies == nil {
		f.domainArchivePolicies = map[int64]directory.ArchivePolicySettings{}
	}
	if f.phishReports == nil {
		f.phishReports = map[int64]directory.PhishingReport{}
	}
	if f.phishPayloads == nil {
		f.phishPayloads = map[int64][]byte{}
	}
}

func (f *fakeDir) GetDomainAVUserPolicy(domain string) (string, error) {
	f.ensureQuarantineState()
	return f.avUserPolicies[strings.ToLower(strings.TrimSpace(domain))], f.readErrs["GetDomainAVUserPolicy"]
}

func (f *fakeDir) SetDomainAVUserPolicy(domain, policy string) error {
	if !directory.ValidAVUserPolicy(policy, true) {
		return fmt.Errorf("invalid policy %q", policy)
	}
	f.ensureQuarantineState()
	f.avUserPolicies[strings.ToLower(strings.TrimSpace(domain))] = policy
	return nil
}

func (f *fakeDir) ListQuarantineFiltered(fl directory.AVQuarantineFilter) ([]directory.QuarantineRecord, error) {
	f.quarantineIDs, f.quarantineAll = fl.DomainIDs, fl.All
	var out []directory.QuarantineRecord
	for _, r := range f.quarantine {
		if !fl.All && !containsInt64(fl.DomainIDs, r.DomainID) {
			continue
		}
		if fl.Status != "" && r.Status != fl.Status {
			continue
		}
		if fl.RequestsOnly && r.ReleaseRequestStatus != directory.AVReqPending {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func containsInt64(list []int64, target int64) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func (f *fakeDir) GetQuarantine(id int64) (directory.QuarantineRecord, bool, error) {
	for _, r := range f.quarantine {
		if r.ID == id {
			return r, true, nil
		}
	}
	return directory.QuarantineRecord{}, false, nil
}

func (f *fakeDir) DeleteQuarantine(id int64) error {
	var next []directory.QuarantineRecord
	for _, r := range f.quarantine {
		if r.ID != id {
			next = append(next, r)
		}
	}
	f.quarantine = next
	return nil
}

func (f *fakeDir) DenyAVQuarantineReleaseRequest(id int64, actor, reason string, when int64) (bool, error) {
	for i := range f.quarantine {
		if f.quarantine[i].ID == id && f.quarantine[i].Status == directory.AVStatusHeld &&
			f.quarantine[i].ReleaseRequestStatus == directory.AVReqPending {
			f.quarantine[i].ReleaseRequestStatus = directory.AVReqDenied
			f.quarantine[i].DecidedBy = actor
			f.quarantine[i].DecidedAt = when
			f.quarantine[i].DecisionReason = reason
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeDir) PruneExpiredAVQuarantine(now int64) (int64, error) {
	var next []directory.QuarantineRecord
	var count int64
	for _, r := range f.quarantine {
		if r.ExpiresAt > 0 && r.ExpiresAt <= now {
			count++
			continue
		}
		next = append(next, r)
	}
	f.quarantine = next
	return count, nil
}

func (f *fakeDir) GetAVQuarantineSettings() (directory.AVQuarantineSettings, error) {
	f.ensureQuarantineState()
	return f.avSettings, nil
}

func (f *fakeDir) SetAVQuarantineSettings(s directory.AVQuarantineSettings) error {
	if s.RetainDays < directory.AVMinRetainDays || s.RetainDays > directory.AVMaxRetainDays {
		return fmt.Errorf("invalid retain_days %d", s.RetainDays)
	}
	if !directory.ValidAVUserPolicy(s.UserAVPolicy, false) {
		return fmt.Errorf("invalid user_av_policy %q", s.UserAVPolicy)
	}
	f.ensureQuarantineState()
	s.UpdatedAt = time.Now().Unix()
	f.avSettings = s
	return nil
}

func (f *fakeDir) GetArchivePolicySettings() (directory.ArchivePolicySettings, error) {
	f.ensureQuarantineState()
	return f.archivePolicy, f.readErrs["GetArchivePolicySettings"]
}

func (f *fakeDir) SetArchivePolicySettings(s directory.ArchivePolicySettings) error {
	s = directory.NormalizeArchivePolicy(s)
	if err := directory.ValidateArchivePolicy(s); err != nil {
		return err
	}
	f.ensureQuarantineState()
	s.UpdatedAt = time.Now().Unix()
	f.archivePolicy = s
	return nil
}

func (f *fakeDir) GetDomainArchivePolicy(domainID int64) (directory.ArchivePolicySettings, bool, error) {
	f.ensureQuarantineState()
	if err := f.readErrs["GetDomainArchivePolicy"]; err != nil {
		return directory.ArchivePolicySettings{}, false, err
	}
	p, ok := f.domainArchivePolicies[domainID]
	return p, ok, nil
}

func (f *fakeDir) SetDomainArchivePolicy(domainID int64, s directory.ArchivePolicySettings) error {
	s = directory.NormalizeArchivePolicy(s)
	if err := directory.ValidateArchivePolicy(s); err != nil {
		return err
	}
	f.ensureQuarantineState()
	s.UpdatedAt = time.Now().Unix()
	f.domainArchivePolicies[domainID] = s
	return nil
}

func (f *fakeDir) DeleteDomainArchivePolicy(domainID int64) (bool, error) {
	f.ensureQuarantineState()
	_, ok := f.domainArchivePolicies[domainID]
	delete(f.domainArchivePolicies, domainID)
	return ok, nil
}

func (f *fakeDir) ListPhishingReports(fl directory.PhishingReportFilter) ([]directory.PhishingReport, error) {
	f.ensureQuarantineState()
	var out []directory.PhishingReport
	for _, r := range f.phishReports {
		if !fl.All && !containsInt64(fl.DomainIDs, r.DomainID) {
			continue
		}
		if fl.Status != "" && r.Status != fl.Status {
			continue
		}
		if fl.Type != "" && r.ReportType != fl.Type {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeDir) GetPhishingReport(id int64) (directory.PhishingReport, bool, error) {
	f.ensureQuarantineState()
	r, ok := f.phishReports[id]
	return r, ok, nil
}

func (f *fakeDir) GetPhishingReportRaw(id int64) ([]byte, bool, error) {
	f.ensureQuarantineState()
	b, ok := f.phishPayloads[id]
	return b, ok, nil
}

func (f *fakeDir) DecidePhishingReport(id int64, status, actor, note string, when int64) (bool, error) {
	if !directory.ValidPhishingDecisionStatus(status) {
		return false, fmt.Errorf("invalid status %q", status)
	}
	f.ensureQuarantineState()
	r, ok := f.phishReports[id]
	if !ok {
		return false, nil
	}
	r.Status = status
	r.DecidedBy = actor
	r.DecidedAt = when
	r.DecisionNote = note
	f.phishReports[id] = r
	return true, nil
}

func (f *fakeDir) DeletePhishingReport(id int64) (bool, error) {
	f.ensureQuarantineState()
	_, ok := f.phishReports[id]
	delete(f.phishReports, id)
	delete(f.phishPayloads, id)
	return ok, nil
}
