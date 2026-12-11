package main

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/webhooks"
)

func runWebhookDispatcher(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			runWebhookDispatchPass(ctx, dir, logger)
		}
	}
}

func runWebhookDispatchPass(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	if err := lifecycle.Contain(func() error {
		unlock, locked, lerr := dir.TryLock(ctx, directory.LockWebhookDispatch)
		if lerr != nil || !locked {
			return lerr
		}
		defer unlock()
		rep, err := webhooks.DispatchDue(ctx, dir, 50, 4, time.Now().Unix())
		if err != nil {
			return err
		}
		if rep.Processed > 0 && logger != nil {
			logger.Info(logging.Admin, "webhook.dispatch", logging.Fields{
				"processed": rep.Processed, "delivered": rep.Delivered,
				"retried": rep.Retried, "dead_lettered": rep.DeadLettered, "paused": rep.PausedSubs,
			})
		}
		return nil
	}); err != nil && logger != nil {
		logger.Error(logging.Admin, "webhook.dispatch.error", logging.Fields{"err": err.Error()})
	}
}

func runWebhookRetention(ctx context.Context, dir *directory.SQLDirectory) {
	pruneOnce := func() {
		unlock, locked, err := dir.TryLock(ctx, directory.LockWebhookPrune)
		if err != nil || !locked {
			return
		}
		defer unlock()
		cutoff := time.Now().AddDate(0, 0, -directory.DefaultWebhookRetentionDays).Unix()
		if _, err := dir.PruneWebhookDeliveriesBefore(cutoff); err != nil {
			return
		}
	}
	pruneOnce()
	tick := time.NewTicker(1 * time.Hour)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			pruneOnce()
		}
	}
}
