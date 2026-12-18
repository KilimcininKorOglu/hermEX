package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func (f *fakeDir) ensureMRMState() {
	if f.mrmTags == nil {
		f.mrmTags = make(map[int64]directory.RetentionTag)
	}
	if f.mrmPolicies == nil {
		f.mrmPolicies = make(map[int64]directory.RetentionPolicy)
	}
	if f.userArchives == nil {
		f.userArchives = make(map[string]directory.ArchiveStatus)
	}
	if f.userRetentions == nil {
		f.userRetentions = make(map[string]directory.UserRetentionState)
	}
	if f.domainRetPolicies == nil {
		f.domainRetPolicies = make(map[int64]int64)
	}
	if !f.mrmSettingsFound {
		f.mrmSettings = directory.MRMSettings{
			Enabled:         true,
			IntervalMinutes: directory.DefaultMRMIntervalMinutes,
			BatchSize:       directory.DefaultMRMBatchSize,
		}
		f.mrmSettingsFound = true
	}
}

func (f *fakeDir) getReadErr(key string) error {
	if f.readErrs == nil {
		return nil
	}
	return f.readErrs[key]
}

func (f *fakeDir) nextMRMSeq() int64 {
	f.nextMRMID++
	return f.nextMRMID
}

func (f *fakeDir) ListRetentionTags() ([]directory.RetentionTag, error) {
	if err := f.getReadErr("retentionTags"); err != nil {
		return nil, err
	}
	f.ensureMRMState()
	out := make([]directory.RetentionTag, 0, len(f.mrmTags))
	for _, t := range f.mrmTags {
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeDir) GetRetentionTag(id int64) (directory.RetentionTag, bool, error) {
	f.ensureMRMState()
	t, ok := f.mrmTags[id]
	return t, ok, nil
}

func (f *fakeDir) CreateRetentionTag(t directory.RetentionTag) (int64, error) {
	f.ensureMRMState()
	if strings.TrimSpace(t.Name) == "" {
		return 0, fmt.Errorf("name required")
	}
	t.ID = f.nextMRMSeq()
	if t.GUID == "" {
		t.GUID = fmt.Sprintf("10000000-0000-0000-0000-%012d", t.ID)
	}
	t.CreatedAt = time.Now().Unix()
	t.UpdatedAt = t.CreatedAt
	f.mrmTags[t.ID] = t
	return t.ID, nil
}

func (f *fakeDir) UpdateRetentionTag(t directory.RetentionTag) (bool, error) {
	f.ensureMRMState()
	cur, ok := f.mrmTags[t.ID]
	if !ok {
		return false, nil
	}
	if t.GUID == "" {
		t.GUID = cur.GUID
	}
	t.CreatedAt = cur.CreatedAt
	t.UpdatedAt = time.Now().Unix()
	f.mrmTags[t.ID] = t
	return true, nil
}

func (f *fakeDir) DeleteRetentionTag(id int64) (bool, error) {
	f.ensureMRMState()
	t, ok := f.mrmTags[id]
	if !ok {
		return false, nil
	}
	if t.IsSystem {
		return false, fmt.Errorf("cannot delete system tag")
	}
	delete(f.mrmTags, id)
	return true, nil
}

func (f *fakeDir) ListRetentionPolicies() ([]directory.RetentionPolicy, error) {
	if err := f.getReadErr("retentionPolicies"); err != nil {
		return nil, err
	}
	f.ensureMRMState()
	out := make([]directory.RetentionPolicy, 0, len(f.mrmPolicies))
	for _, p := range f.mrmPolicies {
		out = append(out, f.hydrateFakePolicy(p))
	}
	return out, nil
}

func (f *fakeDir) GetRetentionPolicy(id int64) (directory.RetentionPolicy, bool, error) {
	f.ensureMRMState()
	p, ok := f.mrmPolicies[id]
	if !ok {
		return directory.RetentionPolicy{}, false, nil
	}
	return f.hydrateFakePolicy(p), true, nil
}

func (f *fakeDir) hydrateFakePolicy(p directory.RetentionPolicy) directory.RetentionPolicy {
	var tags []directory.RetentionTag
	for _, tid := range p.TagIDs {
		if t, ok := f.mrmTags[tid]; ok {
			tags = append(tags, t)
		}
	}
	p.Tags = tags
	return p
}

func (f *fakeDir) CreateRetentionPolicy(p directory.RetentionPolicy) (int64, error) {
	f.ensureMRMState()
	if strings.TrimSpace(p.Name) == "" {
		return 0, fmt.Errorf("policy name required")
	}
	p.ID = f.nextMRMSeq()
	p.CreatedAt = time.Now().Unix()
	p.UpdatedAt = p.CreatedAt
	f.mrmPolicies[p.ID] = p
	return p.ID, nil
}

func (f *fakeDir) UpdateRetentionPolicy(p directory.RetentionPolicy) (bool, error) {
	f.ensureMRMState()
	cur, ok := f.mrmPolicies[p.ID]
	if !ok {
		return false, nil
	}
	p.CreatedAt = cur.CreatedAt
	p.UpdatedAt = time.Now().Unix()
	f.mrmPolicies[p.ID] = p
	return true, nil
}

func (f *fakeDir) DeleteRetentionPolicy(id int64) (bool, error) {
	f.ensureMRMState()
	if _, ok := f.mrmPolicies[id]; !ok {
		return false, nil
	}
	delete(f.mrmPolicies, id)
	return true, nil
}

func (f *fakeDir) SetDomainDefaultRetentionPolicy(domainID int64, policyID *int64) (bool, error) {
	f.ensureMRMState()
	found := false
	for i := range f.domains {
		if f.domains[i].ID == domainID {
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	if policyID == nil || *policyID == 0 {
		delete(f.domainRetPolicies, domainID)
	} else {
		f.domainRetPolicies[domainID] = *policyID
	}
	return true, nil
}

func (f *fakeDir) SetUserRetention(username string, policyID *int64, hold bool, comment string) (bool, error) {
	f.ensureMRMState()
	u, ok, err := f.GetUser(username)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	var pid int64
	if policyID != nil {
		pid = *policyID
	}
	f.userRetentions[strings.ToLower(u.Username)] = directory.UserRetentionState{
		Username:      u.Username,
		PolicyID:      pid,
		RetentionHold: hold,
		HoldComment:   comment,
	}
	return true, nil
}

func (f *fakeDir) GetUserRetentionState(username string) (directory.UserRetentionState, bool, error) {
	f.ensureMRMState()
	u, ok, err := f.GetUser(username)
	if err != nil {
		return directory.UserRetentionState{}, false, err
	}
	if !ok {
		return directory.UserRetentionState{}, false, nil
	}
	st := f.userRetentions[strings.ToLower(u.Username)]
	st.Username = u.Username
	eff, eok, err := f.GetEffectiveUserRetention(u.Username)
	if err != nil {
		return directory.UserRetentionState{}, false, err
	}
	if eok {
		st.EffectivePolicy = eff
	}
	return st, true, nil
}

func (f *fakeDir) GetEffectiveUserRetention(user string) (*directory.EffectiveRetentionPolicy, bool, error) {
	f.ensureMRMState()
	u, ok, err := f.GetUser(user)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	st := f.userRetentions[strings.ToLower(u.Username)]
	pid := st.PolicyID
	src := "user"
	if pid == 0 {
		pid = f.domainRetPolicies[u.DomainID]
		src = "domain"
	}
	if pid == 0 {
		return &directory.EffectiveRetentionPolicy{Hold: st.RetentionHold, HoldComment: st.HoldComment}, st.RetentionHold, nil
	}
	pol, pok, err := f.GetRetentionPolicy(pid)
	if err != nil {
		return nil, false, err
	}
	if !pok {
		return &directory.EffectiveRetentionPolicy{Hold: st.RetentionHold, HoldComment: st.HoldComment}, st.RetentionHold, nil
	}
	return &directory.EffectiveRetentionPolicy{Source: src, Policy: pol, Hold: st.RetentionHold, HoldComment: st.HoldComment}, true, nil
}

func (f *fakeDir) GetMRMSettings() (directory.MRMSettings, bool, error) {
	if err := f.getReadErr("mrmSettings"); err != nil {
		return directory.MRMSettings{}, false, err
	}
	f.ensureMRMState()
	return f.mrmSettings, f.mrmSettingsFound, nil
}

func (f *fakeDir) SetMRMSettings(s directory.MRMSettings) error {
	f.ensureMRMState()
	s.UpdatedAt = time.Now().Unix()
	f.mrmSettings = s
	f.mrmSettingsFound = true
	return nil
}

func (f *fakeDir) ListMRMRuns(limit int) ([]directory.MRMRun, error) {
	if err := f.getReadErr("mrmRuns"); err != nil {
		return nil, err
	}
	f.ensureMRMState()
	out := append([]directory.MRMRun(nil), f.mrmRuns...)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeDir) CreateMRMRun(run directory.MRMRun) (int64, error) {
	f.ensureMRMState()
	run.ID = f.nextMRMSeq()
	f.mrmRuns = append([]directory.MRMRun{run}, f.mrmRuns...)
	return run.ID, nil
}

func (f *fakeDir) FinishMRMRun(run directory.MRMRun) error {
	f.ensureMRMState()
	for i := range f.mrmRuns {
		if f.mrmRuns[i].ID == run.ID {
			f.mrmRuns[i] = run
			return nil
		}
	}
	return nil
}

func (f *fakeDir) ListMRMTargetMailboxesForHomeserver(int) ([]directory.MRMTargetMailbox, error) {
	f.ensureMRMState()
	var out []directory.MRMTargetMailbox
	for _, u := range f.users {
		arch := f.userArchives[strings.ToLower(u.Username)]
		st := f.userRetentions[strings.ToLower(u.Username)]
		maildir := ""
		detail, ok, err := f.GetUser(u.Username)
		if err != nil {
			return nil, err
		}
		if ok {
			maildir = detail.Maildir
		}
		out = append(out, directory.MRMTargetMailbox{
			Username:          u.Username,
			Maildir:           maildir,
			ArchiveEnabled:    arch.Enabled,
			ArchiveMaildir:    arch.Maildir,
			ArchiveQuotaKB:    arch.QuotaKB,
			RetentionPolicyID: st.PolicyID,
			RetentionHold:     st.RetentionHold,
			HoldComment:       st.HoldComment,
		})
	}
	return out, nil
}

func (f *fakeDir) EnableUserArchive(username, archiveMaildir, displayName string, quotaKB *int64) (directory.ArchiveStatus, error) {
	f.ensureMRMState()
	key := strings.ToLower(username)
	u, ok, err := f.GetUser(username)
	if err != nil {
		return directory.ArchiveStatus{}, err
	}
	if !ok {
		return directory.ArchiveStatus{}, fmt.Errorf("user not found")
	}
	cur := f.userArchives[key]
	applyFakeArchiveDefaults(&cur, u, archiveMaildir, displayName, quotaKB)
	f.userArchives[key] = cur
	f.syncFakeUserArchive(key, cur)
	return cur, nil
}

func applyFakeArchiveDefaults(cur *directory.ArchiveStatus, u directory.UserDetail, archiveMaildir, displayName string, quotaKB *int64) {
	cur.Username = u.Username
	cur.Enabled = true
	cur.Provisioned = true
	if cur.GUID == "" {
		cur.GUID = fmt.Sprintf("aaaaaaaa-0000-0000-0000-%012d", u.ID)
	}
	if archiveMaildir != "" && cur.Maildir == "" {
		cur.Maildir = archiveMaildir
	}
	if strings.TrimSpace(displayName) != "" {
		cur.DisplayName = displayName
	} else if cur.DisplayName == "" {
		cur.DisplayName = "Online Archive - " + u.Username
	}
	if quotaKB != nil {
		cur.QuotaKB = *quotaKB
	} else if cur.QuotaKB == 0 {
		cur.QuotaKB = directory.DefaultArchiveQuotaKB
	}
}

func (f *fakeDir) DisableUserArchive(username string) (bool, error) {
	f.ensureMRMState()
	key := strings.ToLower(username)
	cur, ok := f.userArchives[key]
	if !ok {
		return false, nil
	}
	cur.Enabled = false
	f.userArchives[key] = cur
	f.syncFakeUserArchive(key, cur)
	return true, nil
}

func (f *fakeDir) UpdateUserArchive(username, displayName string, quotaKB *int64) (bool, error) {
	f.ensureMRMState()
	key := strings.ToLower(username)
	cur, ok := f.userArchives[key]
	if !ok {
		return false, nil
	}
	if strings.TrimSpace(displayName) != "" {
		cur.DisplayName = displayName
	}
	if quotaKB != nil {
		cur.QuotaKB = *quotaKB
	}
	f.userArchives[key] = cur
	f.syncFakeUserArchive(key, cur)
	return true, nil
}

func (f *fakeDir) PurgeUserArchive(username string) (bool, error) {
	f.ensureMRMState()
	key := strings.ToLower(username)
	if f.heldMailboxes[key] {
		return false, directory.ErrLitigationHoldActive
	}
	for _, h := range f.litigationHolds {
		if h.Enabled && h.TargetType == directory.HoldTargetUser && strings.EqualFold(h.TargetLabel, key) {
			return false, directory.ErrLitigationHoldActive
		}
	}
	if _, ok := f.userArchives[key]; !ok {
		return false, nil
	}
	delete(f.userArchives, key)
	f.syncFakeUserArchive(key, directory.ArchiveStatus{})
	return true, nil
}

func (f *fakeDir) GetUserArchiveStatus(username string) (directory.ArchiveStatus, bool, error) {
	f.ensureMRMState()
	u, ok, err := f.GetUser(username)
	if err != nil {
		return directory.ArchiveStatus{}, false, err
	}
	if !ok {
		return directory.ArchiveStatus{}, false, nil
	}
	cur := f.userArchives[strings.ToLower(u.Username)]
	cur.Username = u.Username
	return cur, true, nil
}

func (f *fakeDir) syncFakeUserArchive(key string, st directory.ArchiveStatus) {
	if f.knownUsers != nil {
		if u, ok := f.knownUsers[key]; ok {
			u.ArchiveEnabled = st.Enabled
			u.ArchiveGUID = st.GUID
			u.ArchiveMaildir = st.Maildir
			u.ArchiveName = st.DisplayName
			u.ArchiveQuotaKB = st.QuotaKB
			f.knownUsers[key] = u
		}
	}
	if strings.EqualFold(f.userDetail.Username, key) {
		f.userDetail.ArchiveEnabled = st.Enabled
		f.userDetail.ArchiveGUID = st.GUID
		f.userDetail.ArchiveMaildir = st.Maildir
		f.userDetail.ArchiveName = st.DisplayName
		f.userDetail.ArchiveQuotaKB = st.QuotaKB
	}
}

func TestMRMFakeAndHandlersPropagateErrors(t *testing.T) {
	dbErr := errors.New("db down")
	f := &fakeDir{
		users:    []directory.UserInfo{{ID: 1, Username: "alice@example.com", DomainID: 1}},
		readErrs: map[string]error{"GetUser": dbErr},
	}
	assertFakeMRMGetUserErrors(t, f, dbErr)
	assertHandleSetMRMSettingsReadError(t, dbErr)
}

func assertFakeMRMGetUserErrors(t *testing.T, f *fakeDir, want error) {
	t.Helper()
	if _, err := f.SetUserRetention("alice@example.com", nil, true, "hold"); !errors.Is(err, want) {
		t.Fatalf("SetUserRetention err = %v, want %v", err, want)
	}
	if _, _, err := f.GetUserRetentionState("alice@example.com"); !errors.Is(err, want) {
		t.Fatalf("GetUserRetentionState err = %v, want %v", err, want)
	}
	if _, _, err := f.GetEffectiveUserRetention("alice@example.com"); !errors.Is(err, want) {
		t.Fatalf("GetEffectiveUserRetention err = %v, want %v", err, want)
	}
	if _, err := f.ListMRMTargetMailboxesForHomeserver(0); !errors.Is(err, want) {
		t.Fatalf("ListMRMTargetMailboxesForHomeserver err = %v, want %v", err, want)
	}
	if _, err := f.EnableUserArchive("alice@example.com", "/tmp/arch", "Archive", nil); !errors.Is(err, want) {
		t.Fatalf("EnableUserArchive err = %v, want %v", err, want)
	}
	if _, _, err := f.GetUserArchiveStatus("alice@example.com"); !errors.Is(err, want) {
		t.Fatalf("GetUserArchiveStatus err = %v, want %v", err, want)
	}
}

func assertHandleSetMRMSettingsReadError(t *testing.T, dbErr error) {
	t.Helper()
	f := &fakeDir{readErrs: map[string]error{"mrmSettings": dbErr}}
	srv := &Server{dir: f}
	req := httptest.NewRequest(http.MethodPut, "/admin/mrm/settings", bytes.NewBufferString(`{"enabled":true,"interval_minutes":60,"batch_size":100}`))
	req = req.WithContext(context.WithValue(req.Context(), ctxKey{}, claims{Login: "admin@example.com"}))
	rec := httptest.NewRecorder()
	srv.handleSetMRMSettings(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("handleSetMRMSettings status = %d, want 500 (body: %s)", rec.Code, rec.Body.String())
	}
}
