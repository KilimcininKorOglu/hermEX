package admin

import (
	"errors"
	"slices"
	"strings"
	"time"

	"hermex/internal/directory"
)

func (f *fakeDir) initBackupMaps() {
	if f.backupTargets == nil {
		f.backupTargets = map[int64]directory.BackupTarget{}
	}
	if f.backupPolicies == nil {
		f.backupPolicies = map[int64]directory.BackupPolicy{}
	}
	if f.backupRuns == nil {
		f.backupRuns = map[int64]directory.BackupRun{}
	}
	if f.backupDrills == nil {
		f.backupDrills = map[int64]directory.BackupRestoreDrill{}
	}
	if f.backupRestores == nil {
		f.backupRestores = map[int64]directory.BackupItemRestore{}
	}
}

func (f *fakeDir) ListBackupTargets() ([]directory.BackupTarget, error) {
	if err := f.readErrs["ListBackupTargets"]; err != nil {
		return nil, err
	}
	f.initBackupMaps()
	out := make([]directory.BackupTarget, 0, len(f.backupTargets))
	for _, t := range f.backupTargets {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b directory.BackupTarget) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetBackupTarget(id int64) (directory.BackupTarget, bool, error) {
	f.initBackupMaps()
	t, ok := f.backupTargets[id]
	return t, ok, nil
}

func (f *fakeDir) CreateBackupTarget(t directory.BackupTarget) (int64, error) {
	f.initBackupMaps()
	if strings.TrimSpace(t.Name) == "" || strings.TrimSpace(t.Kind) == "" {
		return 0, errors.New("name and kind required")
	}
	for _, cur := range f.backupTargets {
		if strings.EqualFold(cur.Name, strings.TrimSpace(t.Name)) {
			return 0, errors.New("duplicate target name")
		}
	}
	f.nextBackupID++
	t.ID = f.nextBackupID
	setFakeTargetSecretFlags(&t)
	now := time.Now().Unix()
	t.CreatedAt, t.UpdatedAt = now, now
	f.backupTargets[t.ID] = t
	return t.ID, nil
}

func (f *fakeDir) UpdateBackupTarget(t directory.BackupTarget) (bool, error) {
	f.initBackupMaps()
	cur, ok := f.backupTargets[t.ID]
	if !ok {
		return false, nil
	}
	t.S3AccessKey = pickSecret(t.S3AccessKey, cur.S3AccessKey, t.ClearS3AccessKey)
	t.S3SecretKey = pickSecret(t.S3SecretKey, cur.S3SecretKey, t.ClearS3SecretKey)
	t.SFTPPrivateKey = pickSecret(t.SFTPPrivateKey, cur.SFTPPrivateKey, t.ClearSFTPPrivateKey)
	t.SFTPPassword = pickSecret(t.SFTPPassword, cur.SFTPPassword, t.ClearSFTPPassword)
	t.EncryptPassphrase = pickSecret(t.EncryptPassphrase, cur.EncryptPassphrase, t.ClearEncryptPassphrase)
	setFakeTargetSecretFlags(&t)
	t.LastTestOK, t.LastTestError, t.LastTestedAt = cur.LastTestOK, cur.LastTestError, cur.LastTestedAt
	t.CreatedAt, t.UpdatedAt = cur.CreatedAt, time.Now().Unix()
	f.backupTargets[t.ID] = t
	return true, nil
}

func pickSecret(next, cur string, clr bool) string {
	if clr {
		return ""
	}
	if next != "" {
		return next
	}
	return cur
}

func setFakeTargetSecretFlags(t *directory.BackupTarget) {
	t.S3AccessKeySet = t.S3AccessKey != ""
	t.S3SecretKeySet = t.S3SecretKey != ""
	t.SFTPPrivateKeySet = t.SFTPPrivateKey != ""
	t.SFTPPasswordSet = t.SFTPPassword != ""
	t.EncryptPassphraseSet = t.EncryptPassphrase != ""
}

func (f *fakeDir) UpdateBackupTargetTestStatus(id int64, ok bool, errMsg string, testedAt int64) error {
	f.initBackupMaps()
	t, found := f.backupTargets[id]
	if !found {
		return nil
	}
	t.LastTestOK, t.LastTestError, t.LastTestedAt = ok, errMsg, testedAt
	f.backupTargets[id] = t
	return nil
}

func (f *fakeDir) DeleteBackupTarget(id int64) (bool, error) {
	f.initBackupMaps()
	if _, ok := f.backupTargets[id]; !ok {
		return false, nil
	}
	for _, p := range f.backupPolicies {
		if p.TargetID == id {
			return false, errors.New("target still referenced by policy")
		}
	}
	delete(f.backupTargets, id)
	return true, nil
}

func (f *fakeDir) ListBackupPolicies() ([]directory.BackupPolicy, error) {
	if err := f.readErrs["ListBackupPolicies"]; err != nil {
		return nil, err
	}
	f.initBackupMaps()
	out := make([]directory.BackupPolicy, 0, len(f.backupPolicies))
	for _, p := range f.backupPolicies {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b directory.BackupPolicy) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetBackupPolicy(id int64) (directory.BackupPolicy, bool, error) {
	f.initBackupMaps()
	p, ok := f.backupPolicies[id]
	return p, ok, nil
}

func (f *fakeDir) CreateBackupPolicy(p directory.BackupPolicy) (int64, error) {
	f.initBackupMaps()
	if _, ok := f.backupTargets[p.TargetID]; !ok {
		return 0, errors.New("target does not exist")
	}
	f.nextBackupID++
	p.ID = f.nextBackupID
	now := time.Now().Unix()
	p.CreatedAt, p.UpdatedAt = now, now
	f.backupPolicies[p.ID] = p
	return p.ID, nil
}

func (f *fakeDir) UpdateBackupPolicy(p directory.BackupPolicy) (bool, error) {
	f.initBackupMaps()
	cur, ok := f.backupPolicies[p.ID]
	if !ok {
		return false, nil
	}
	p.CreatedAt, p.UpdatedAt = cur.CreatedAt, time.Now().Unix()
	f.backupPolicies[p.ID] = p
	return true, nil
}

func (f *fakeDir) UpdateBackupPolicyScheduleState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	f.initBackupMaps()
	p, ok := f.backupPolicies[id]
	if !ok {
		return nil
	}
	p.NextRunAt, p.LastRunAt, p.LastStatus, p.LastError = nextRunAt, lastRunAt, status, errMsg
	f.backupPolicies[id] = p
	return nil
}

func (f *fakeDir) DeleteBackupPolicy(id int64) (bool, error) {
	f.initBackupMaps()
	if _, ok := f.backupPolicies[id]; !ok {
		return false, nil
	}
	delete(f.backupPolicies, id)
	for rid, r := range f.backupRuns {
		if r.PolicyID == id {
			delete(f.backupRuns, rid)
		}
	}
	return true, nil
}

func (f *fakeDir) InsertBackupRun(r directory.BackupRun) (int64, error) {
	f.initBackupMaps()
	f.nextBackupID++
	r.ID = f.nextBackupID
	f.backupRuns[r.ID] = r
	return r.ID, nil
}

func (f *fakeDir) FinishBackupRun(r directory.BackupRun) error {
	f.initBackupMaps()
	f.backupRuns[r.ID] = r
	return nil
}

func (f *fakeDir) MarkBackupRunVerified(id, verifiedAt int64, ok bool, errMsg string) error {
	f.initBackupMaps()
	r, found := f.backupRuns[id]
	if !found {
		return nil
	}
	r.VerifiedAt, r.VerifyOK, r.VerifyError = verifiedAt, ok, errMsg
	f.backupRuns[id] = r
	return nil
}

func (f *fakeDir) MarkBackupRunsPruned(ids []int64, prunedAt int64) error {
	f.initBackupMaps()
	for _, id := range ids {
		if r, ok := f.backupRuns[id]; ok {
			r.Status, r.PrunedAt = "pruned", prunedAt
			f.backupRuns[id] = r
		}
	}
	return nil
}

func (f *fakeDir) ListBackupRuns(flt directory.BackupRunFilter) ([]directory.BackupRun, error) {
	if err := f.readErrs["ListBackupRuns"]; err != nil {
		return nil, err
	}
	f.initBackupMaps()
	var out []directory.BackupRun
	for _, r := range f.backupRuns {
		if flt.PolicyID > 0 && r.PolicyID != flt.PolicyID {
			continue
		}
		if flt.Status != "" && r.Status != flt.Status {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b directory.BackupRun) int {
		if a.ID > b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetBackupRun(id int64) (directory.BackupRun, bool, error) {
	f.initBackupMaps()
	r, ok := f.backupRuns[id]
	return r, ok, nil
}

func (f *fakeDir) CountFailedBackupRunsSince(sinceUnix int64) (int64, error) {
	f.initBackupMaps()
	var n int64
	for _, r := range f.backupRuns {
		if r.Status == "failed" && r.FinishedAt >= sinceUnix {
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) GetBackupStats() (directory.BackupStats, error) {
	f.initBackupMaps()
	var st directory.BackupStats
	f.countBackupTargetAndPolicyStats(&st)
	f.fillFakeRunAndDrillStats(&st)
	return st, nil
}

func (f *fakeDir) countBackupTargetAndPolicyStats(st *directory.BackupStats) {
	for _, t := range f.backupTargets {
		st.TargetsTotal++
		if t.Enabled {
			st.TargetsEnabled++
		}
	}
	for _, p := range f.backupPolicies {
		st.PoliciesTotal++
		if p.Enabled {
			st.PoliciesEnabled++
		}
	}
}

func (f *fakeDir) fillFakeRunAndDrillStats(st *directory.BackupStats) {
	for _, r := range f.backupRuns {
		if (r.Status == "succeeded" || r.Status == "pruned") && r.FinishedAt > st.LastSuccessAt {
			st.LastSuccessAt = r.FinishedAt
			st.LastSuccessSizeBytes = r.SizeBytes
		}
		if r.FinishedAt > st.LastFinishedAt {
			st.LastFinishedAt = r.FinishedAt
			st.LastFinishedStatus = r.Status
		}
	}
	for _, dr := range f.backupDrills {
		if dr.FinishedAt >= st.LastDrillAt {
			st.LastDrillAt = dr.FinishedAt
			st.LastDrillStatus = dr.Status
			st.LastDrillDurationMs = dr.DurationMs
		}
	}
}

func (f *fakeDir) UpdateBackupPolicyDrillState(id, nextRunAt, lastRunAt int64, status, errMsg string) error {
	f.initBackupMaps()
	p, ok := f.backupPolicies[id]
	if !ok {
		return nil
	}
	p.DrillNextRunAt, p.DrillLastRunAt, p.DrillLastStatus, p.DrillLastError = nextRunAt, lastRunAt, status, errMsg
	f.backupPolicies[id] = p
	return nil
}

func (f *fakeDir) InsertBackupRestoreDrill(dr directory.BackupRestoreDrill) (int64, error) {
	f.initBackupMaps()
	f.nextBackupID++
	dr.ID = f.nextBackupID
	f.backupDrills[dr.ID] = dr
	return dr.ID, nil
}

func (f *fakeDir) FinishBackupRestoreDrill(dr directory.BackupRestoreDrill) error {
	f.initBackupMaps()
	f.backupDrills[dr.ID] = dr
	return nil
}

func (f *fakeDir) ListBackupRestoreDrills(flt directory.BackupDrillFilter) ([]directory.BackupRestoreDrill, error) {
	if err := f.readErrs["ListBackupRestoreDrills"]; err != nil {
		return nil, err
	}
	f.initBackupMaps()
	var out []directory.BackupRestoreDrill
	for _, dr := range f.backupDrills {
		if flt.PolicyID > 0 && dr.PolicyID != flt.PolicyID {
			continue
		}
		if flt.RunID > 0 && dr.RunID != flt.RunID {
			continue
		}
		if flt.Status != "" && dr.Status != flt.Status {
			continue
		}
		out = append(out, dr)
	}
	slices.SortFunc(out, func(a, b directory.BackupRestoreDrill) int {
		if a.ID > b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}

func (f *fakeDir) GetBackupRestoreDrill(id int64) (directory.BackupRestoreDrill, bool, error) {
	f.initBackupMaps()
	dr, ok := f.backupDrills[id]
	return dr, ok, nil
}

func (f *fakeDir) CountFailedBackupDrillsSince(sinceUnix int64) (int64, error) {
	f.initBackupMaps()
	var n int64
	for _, dr := range f.backupDrills {
		if dr.Status == "failed" && dr.FinishedAt >= sinceUnix {
			n++
		}
	}
	return n, nil
}

func (f *fakeDir) InsertBackupItemRestore(rec directory.BackupItemRestore) (int64, error) {
	f.initBackupMaps()
	f.nextBackupID++
	rec.ID = f.nextBackupID
	f.backupRestores[rec.ID] = rec
	return rec.ID, nil
}

func (f *fakeDir) ListBackupItemRestores(flt directory.BackupItemRestoreFilter) ([]directory.BackupItemRestore, error) {
	if err := f.readErrs["ListBackupItemRestores"]; err != nil {
		return nil, err
	}
	f.initBackupMaps()
	var out []directory.BackupItemRestore
	for _, rec := range f.backupRestores {
		if flt.RunID > 0 && rec.RunID != flt.RunID {
			continue
		}
		if flt.TargetMailbox != "" && rec.TargetMailbox != flt.TargetMailbox {
			continue
		}
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b directory.BackupItemRestore) int {
		if a.ID > b.ID {
			return -1
		}
		return 1
	})
	return out, nil
}
