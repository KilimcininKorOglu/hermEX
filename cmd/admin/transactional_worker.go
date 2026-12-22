package main

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const transactionalPruneInterval = time.Hour

func runTransactionalPruneWorker(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(transactionalPruneInterval)
	defer ticker.Stop()
	for {
		runTransactionalPruneTick(ctx, dir, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runTransactionalPruneTick(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockTransactionalPrune)
	if err != nil || !ok {
		return
	}
	defer release()
	if err := lifecycle.Contain(func() error {
		_, _, pErr := dir.PruneTransactionalState(now)
		return pErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "transactional.prune_failed", logging.Fields{"err": err.Error()})
	}
}
