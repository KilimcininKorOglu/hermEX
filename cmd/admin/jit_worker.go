package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const jitGrantPollInterval = 60 * time.Second

func runJITGrantsWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(jitGrantPollInterval)
	defer ticker.Stop()
	for {
		runJITGrantsTick(ctx, srv, dir, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runJITGrantsTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockJITGrants)
	if err != nil || !ok {
		return
	}
	defer release()
	if err := lifecycle.Contain(func() error {
		_, sErr := srv.RunJITGrantsSweep(ctx, now, 200)
		return sErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "jit_grants.sweep_failed", logging.Fields{"err": err.Error()})
	}
}
