package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

func runDNSSyncWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var lastPrune time.Time
	for {
		runDNSSyncTick(ctx, srv, dir, logger, &lastPrune)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runDNSSyncTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, lastPrune *time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockDNSSync)
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "dns_sync.lock_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	if !ok {
		return
	}
	defer release()

	passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if cErr := lifecycle.Contain(func() error {
		_, sErr := srv.RunDNSSyncSweep(passCtx, directory.DNSSyncTriggerScheduled, true, "scheduler")
		return sErr
	}); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "dns_sync.sweep_failed", logging.Fields{"err": cErr.Error()})
	}
	maybePruneDNSSyncRuns(dir, logger, lastPrune)
}

func maybePruneDNSSyncRuns(dir *directory.SQLDirectory, logger *logging.Logger, lastPrune *time.Time) {
	now := time.Now().UTC()
	if !lastPrune.IsZero() && now.Sub(*lastPrune) < time.Hour {
		return
	}
	cfg, _, err := dir.GetDNSSyncSettings()
	if err != nil || cfg.RunRetentionDays <= 0 {
		return
	}
	cutoff := now.Add(-time.Duration(cfg.RunRetentionDays) * 24 * time.Hour).UnixMilli()
	if _, pErr := dir.PruneDNSSyncRuns(cutoff); pErr != nil && logger != nil {
		logger.Warn(logging.Admin, "dns_sync.prune_failed", logging.Fields{"err": pErr.Error()})
		return
	}
	*lastPrune = now
}
