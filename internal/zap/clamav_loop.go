package zap

import (
	"context"
	"fmt"
	"time"

	"hermex/internal/antivirus"
	"hermex/internal/directory"
	"hermex/internal/logging"
)

// RunClamAVLoop polls clamd VERSION on the live zap_settings interval and starts
// an automatic ZAP sweep whenever the signature revision advances.
func (m *Manager) RunClamAVLoop(ctx context.Context) {
	if m == nil || m.dir == nil {
		return
	}
	for {
		wait := m.nextPollInterval()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.pollSafely(ctx)
		}
	}
}

func (m *Manager) nextPollInterval() time.Duration {
	st, err := m.dir.GetZAPSettings()
	if err != nil || st.PollIntervalSeconds < directory.MinZAPPollIntervalSeconds {
		return time.Duration(directory.DefaultZAPPollIntervalSeconds) * time.Second
	}
	return time.Duration(st.PollIntervalSeconds) * time.Second
}

func (m *Manager) pollSafely(ctx context.Context) {
	swept, err := m.RunClamAVPollOnce(ctx)
	if err != nil {
		m.logWarn("zap.clamav_poll.fail", "clamd", err)
		return
	}
	if swept && m.logger != nil {
		m.logger.Info(logging.Admin, "zap.clamav_poll.swept", logging.Fields{"swept": true})
	}
}

// RunClamAVPollOnce checks clamd VERSION under LockZAPClamAVPoll. On the first
// observation (empty baseline), it records the current version without scanning.
func (m *Manager) RunClamAVPollOnce(ctx context.Context) (bool, error) {
	if m.scanner == nil {
		return false, nil
	}
	st, err := m.dir.GetZAPSettings()
	if err != nil {
		return false, err
	}
	if !st.Enabled || !st.AutoClamAVEnabled {
		return false, nil
	}
	release, locked, err := m.dir.TryLock(ctx, directory.LockZAPClamAVPoll)
	if err != nil || !locked {
		return false, err
	}
	defer release()
	return m.checkAndSweepClamAV(ctx, st)
}

func (m *Manager) checkAndSweepClamAV(ctx context.Context, st directory.ZAPSettings) (bool, error) {
	ver, err := m.scanner.Version()
	if err != nil {
		return false, err
	}
	if st.LastClamAVVersion == "" {
		return false, m.dir.UpdateZAPClamAVState(ver, 0)
	}
	if antivirus.ParseSignatureRevision(ver) == antivirus.ParseSignatureRevision(st.LastClamAVVersion) {
		return false, nil
	}
	lookback := st.LookbackHours
	if lookback <= 0 {
		lookback = directory.DefaultZAPLookbackHours
	}
	job, items, runErr := m.RunJob(ctx, RunRequest{
		TriggerType: directory.ZAPTriggerClamAVUpdate,
		Action:      st.DefaultAction,
		ScopeType:   directory.ZAPScopeAll,
		Criteria:    directory.ZAPCriteria{UseClamAV: true, LookbackHours: lookback, IncludeDeleted: true},
		Reason:      fmt.Sprintf("ClamAV signature update: %s -> %s", antivirus.ParseSignatureRevision(st.LastClamAVVersion), antivirus.ParseSignatureRevision(ver)),
		RequestedBy: "system:clamav-watch",
	})
	if runErr != nil {
		return false, runErr
	}
	if m.logger != nil {
		m.logger.Info(logging.Admin, "zap.clamav_update.done", logging.Fields{"job_id": job.ID, "items": len(items)})
	}
	if uErr := m.dir.UpdateZAPClamAVState(ver, m.now().Unix()); uErr != nil {
		return true, uErr
	}
	return true, nil
}

// TriggerClamAVScan runs an on-demand ClamAV ZAP sweep across all mailboxes.
func (m *Manager) TriggerClamAVScan(ctx context.Context, actor string, lookbackHours int, dryRun bool) (directory.ZAPJob, []directory.ZAPJobItem, error) {
	st, err := m.dir.GetZAPSettings()
	if err != nil {
		return directory.ZAPJob{}, nil, err
	}
	if lookbackHours <= 0 {
		lookbackHours = st.LookbackHours
	}
	action := st.DefaultAction
	if !directory.ValidZAPAction(action) {
		action = directory.ZAPActionQuarantine
	}
	job, items, runErr := m.RunJob(ctx, RunRequest{
		TriggerType: directory.ZAPTriggerClamAVManual,
		Action:      action,
		DryRun:      dryRun,
		ScopeType:   directory.ZAPScopeAll,
		Criteria:    directory.ZAPCriteria{UseClamAV: true, LookbackHours: lookbackHours, IncludeDeleted: true},
		Reason:      "Manual ClamAV post-delivery ZAP scan",
		RequestedBy: actor,
	})
	if runErr == nil && m.scanner != nil && !dryRun {
		if ver, vErr := m.scanner.Version(); vErr == nil {
			if uErr := m.dir.UpdateZAPClamAVState(ver, m.now().Unix()); uErr != nil {
				m.logWarn("zap.clamav_state.fail", actor, uErr)
			}
		}
	}
	return job, items, runErr
}
