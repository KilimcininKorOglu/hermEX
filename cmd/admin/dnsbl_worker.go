package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

func runDNSBLMonitorWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var lastPrune time.Time
	for {
		runDNSBLMonitorTick(ctx, srv, dir, logger, &lastPrune)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runDNSBLMonitorTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, lastPrune *time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockDNSBLMonitor)
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "dnsbl_monitor.lock_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	if !ok {
		return
	}
	defer release()

	cfg, err := dir.GetDNSBLMonitorSettings()
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "dnsbl_monitor.settings_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	now := time.Now().UTC().Unix()
	if shouldRunDNSBLSweep(cfg, now) {
		runScheduledDNSBLSweep(ctx, srv, logger)
	}
	maybePruneDNSBLRuns(dir, cfg, logger, lastPrune)
}

func shouldRunDNSBLSweep(cfg directory.DNSBLMonitorSettings, now int64) bool {
	return cfg.Enabled && (cfg.LastSweepAt == 0 || now-cfg.LastSweepAt >= int64(cfg.IntervalMinutes)*60)
}

func runScheduledDNSBLSweep(ctx context.Context, srv *admin.Server, logger *logging.Logger) {
	passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if cErr := lifecycle.Contain(func() error {
		_, sErr := srv.RunDNSBLSweep(passCtx, "scheduled", "", true, "scheduler")
		return sErr
	}); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "dnsbl_monitor.sweep_failed", logging.Fields{"err": cErr.Error()})
	}
}

func maybePruneDNSBLRuns(dir *directory.SQLDirectory, cfg directory.DNSBLMonitorSettings, logger *logging.Logger, lastPrune *time.Time) {
	now := time.Now().UTC()
	if !lastPrune.IsZero() && now.Sub(*lastPrune) < time.Hour {
		return
	}
	if cfg.HistoryRetentionDays <= 0 {
		return
	}
	cutoff := now.Add(-time.Duration(cfg.HistoryRetentionDays) * 24 * time.Hour).Unix()
	if _, pErr := dir.PruneDNSBLCheckRuns(cutoff); pErr != nil && logger != nil {
		logger.Warn(logging.Admin, "dnsbl_monitor.prune_failed", logging.Fields{"err": pErr.Error()})
		return
	}
	*lastPrune = now
}
