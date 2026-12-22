package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const loginAlertPollInterval = 30 * time.Second

func runLoginAlertWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(loginAlertPollInterval)
	defer ticker.Stop()
	for {
		runLoginAlertTick(ctx, srv, dir, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runLoginAlertTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockLoginAlerts)
	if err != nil || !ok {
		return
	}
	defer release()
	if err := lifecycle.Contain(func() error {
		_, _, sErr := srv.RunLoginAlertsSweep(ctx, now, 200)
		return sErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "security_center.sweep_failed", logging.Fields{"err": err.Error()})
	}
}
