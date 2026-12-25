package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

func runStatusPageWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var lastRun time.Time
	var lastPrune time.Time
	for {
		runStatusPageTick(ctx, srv, dir, logger, &lastRun, &lastPrune)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runStatusPageTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, lastRun, lastPrune *time.Time) {
	st, _, err := dir.GetStatusPageSettings()
	if err != nil {
		return
	}
	interval := time.Duration(st.RefreshSeconds) * time.Second
	if interval < 15*time.Second {
		interval = time.Minute
	}
	now := time.Now().UTC()
	if !lastRun.IsZero() && now.Sub(*lastRun) < interval {
		return
	}
	release, ok, lErr := dir.TryLock(ctx, directory.LockStatusPage)
	if lErr != nil || !ok {
		return
	}
	defer release()

	passCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if cErr := lifecycle.Contain(func() error {
		_, rErr := srv.RefreshPublicStatusSnapshot(passCtx)
		return rErr
	}); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "status_page.refresh_failed", logging.Fields{"err": cErr.Error()})
	} else {
		*lastRun = now
	}
	maybePruneStatusIncidents(dir, logger, st, lastPrune)
}

func maybePruneStatusIncidents(dir *directory.SQLDirectory, logger *logging.Logger, st directory.StatusPageSettings, lastPrune *time.Time) {
	now := time.Now().UTC()
	if !lastPrune.IsZero() && now.Sub(*lastPrune) < time.Hour {
		return
	}
	if st.IncidentHistoryDays <= 0 {
		return
	}
	cutoff := now.Add(-time.Duration(st.IncidentHistoryDays) * 24 * time.Hour).UnixMilli()
	if _, err := dir.PruneOldStatusIncidents(cutoff); err != nil && logger != nil {
		logger.Warn(logging.Admin, "status_page.prune_failed", logging.Fields{"err": err.Error()})
		return
	}
	*lastPrune = now
}
