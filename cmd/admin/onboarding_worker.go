package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

func runDomainOnboardingWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		runDomainOnboardingTick(ctx, srv, dir, logger)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runDomainOnboardingTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	release, ok, err := dir.TryLock(ctx, directory.LockDomainOnboarding)
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "onboarding.lock_failed", logging.Fields{"err": err.Error()})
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
		_, _, sErr := srv.RunDomainOnboardingSweep(passCtx, true, "scheduler")
		return sErr
	}); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "onboarding.sweep_failed", logging.Fields{"err": cErr.Error()})
	}
}
