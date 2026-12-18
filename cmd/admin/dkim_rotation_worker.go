package main

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/dkimrotate"
	"hermex/internal/logging"
)

func runDKIMRotationScheduler(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	eng := &dkimrotate.Engine{Dir: dir, Logger: logger}
	var lastRun time.Time
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		now := time.Now().UTC()
		if dkimRotationDue(dir, lastRun, now) {
			if runDKIMRotationPass(ctx, dir, eng, logger) {
				lastRun = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func dkimRotationDue(dir *directory.SQLDirectory, lastRun, now time.Time) bool {
	if lastRun.IsZero() {
		return true
	}
	defs, _, err := dir.GetDKIMRotationDefaults()
	interval := time.Duration(directory.DefaultDKIMRotationCheckMinutes) * time.Minute
	if err == nil && defs.DNSCheckIntervalMinutes > 0 {
		interval = time.Duration(defs.DNSCheckIntervalMinutes) * time.Minute
	}
	return now.Sub(lastRun) >= interval
}

func runDKIMRotationPass(ctx context.Context, dir *directory.SQLDirectory, eng *dkimrotate.Engine, logger *logging.Logger) bool {
	release, ok, err := dir.TryLock(ctx, directory.LockDKIMRotation)
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "dkim_rotation.lock_failed", logging.Fields{"err": err.Error()})
		}
		return false
	}
	if !ok {
		return false
	}
	defer release()

	passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := eng.RunPass(passCtx); err != nil && logger != nil {
		logger.Warn(logging.Admin, "dkim_rotation.pass_failed", logging.Fields{"err": err.Error()})
	}
	return true
}
