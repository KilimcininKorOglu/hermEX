package main

import (
	"context"
	"time"

	"hermex/internal/directory"
	"hermex/internal/inboundroute"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

func runInboundRouteDispatcher(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			runInboundRouteDispatchPass(ctx, dir, logger)
		}
	}
}

func runInboundRouteDispatchPass(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	if err := lifecycle.Contain(func() error {
		unlock, locked, lerr := dir.TryLock(ctx, directory.LockInboundRouteDispatch)
		if lerr != nil || !locked {
			return lerr
		}
		defer unlock()
		rep, err := inboundroute.DispatchDue(ctx, dir, 50, 4, time.Now().Unix())
		if err != nil {
			return err
		}
		if rep.Processed > 0 && logger != nil {
			logger.Info(logging.Admin, "inbound_route.dispatch", logging.Fields{
				"processed": rep.Processed, "delivered": rep.Delivered,
				"retried": rep.Retried, "dead_lettered": rep.DeadLettered, "paused": rep.PausedRoutes,
			})
		}
		return nil
	}); err != nil && logger != nil {
		logger.Error(logging.Admin, "inbound_route.dispatch.error", logging.Fields{"err": err.Error()})
	}
}

func runInboundRouteRetention(ctx context.Context, dir *directory.SQLDirectory) {
	pruneOnce := func() {
		unlock, locked, err := dir.TryLock(ctx, directory.LockInboundRoutePrune)
		if err != nil || !locked {
			return
		}
		defer unlock()
		now := time.Now().Unix()
		cutoff := time.Now().AddDate(0, 0, -directory.DefaultInboundRetentionDays).Unix()
		if _, err := dir.PruneInboundRouteDeliveriesBefore(cutoff); err != nil {
			return
		}
		if _, err := dir.PruneExpiredInboundRouteAttachments(now); err != nil {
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
