package main

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/worm"
)

const wormPollInterval = 30 * time.Second

func runWORMArchiveWorker(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(wormPollInterval)
	defer ticker.Stop()
	for {
		runWORMArchiveTick(ctx, dir, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runWORMArchiveTick(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockWORMArchive)
	if err != nil || !ok {
		return
	}
	defer release()
	if err := lifecycle.Contain(func() error {
		sealed, failed, pErr := worm.ProcessBatch(ctx, dir, 50, now)
		if failed > 0 && logger != nil {
			logger.Warn(logging.Admin, "worm.batch_partial", logging.Fields{"sealed": sealed, "failed": failed})
		}
		return pErr
	}); err != nil && logger != nil {
		logger.Warn(logging.Admin, "worm.batch_failed", logging.Fields{"err": err.Error()})
	}
}
