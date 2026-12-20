package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const declarativeDriftPollInterval = 15 * time.Minute

func runDeclarativeDriftWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	tick := time.NewTicker(declarativeDriftPollInterval)
	defer tick.Stop()
	var lastPrune time.Time
	for {
		runDeclarativeDriftTick(ctx, srv, dir, logger, &lastPrune)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runDeclarativeDriftTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, lastPrune *time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockDeclarativeDrift)
	if err != nil || !ok {
		return
	}
	defer release()
	passCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if cErr := lifecycle.Contain(func() error {
		_, found, dErr := srv.CheckDeclarativeBaselineDrift(passCtx, "scheduled", "scheduler")
		if dErr != nil {
			return dErr
		}
		if !found {
			return nil
		}
		return nil
	}); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "declarative_config.drift_check_failed", logging.Fields{"err": cErr.Error()})
	}
	maybePruneDeclarativeRuns(dir, logger, lastPrune)
}

func maybePruneDeclarativeRuns(dir *directory.SQLDirectory, logger *logging.Logger, lastPrune *time.Time) {
	now := time.Now().UTC()
	if !lastPrune.IsZero() && now.Sub(*lastPrune) < 24*time.Hour {
		return
	}
	cutoff := now.Add(-30 * 24 * time.Hour).Unix()
	if _, err := dir.PruneDeclarativeConfigRuns(cutoff); err != nil && logger != nil {
		logger.Warn(logging.Admin, "declarative_config.prune_failed", logging.Fields{"err": err.Error()})
		return
	}
	obsCutoff := now.AddDate(0, 0, -90).Format("2006-01-02")
	if _, err := dir.PruneTLSObservatoryDaily(obsCutoff); err != nil && logger != nil {
		logger.Warn(logging.Admin, "tls_observatory.prune_failed", logging.Fields{"err": err.Error()})
	}
	*lastPrune = now
}
