package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/storageanalytics"
)

const storageAnalyticsPollInterval = 10 * time.Minute

func runStorageAnalyticsScheduler(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(storageAnalyticsPollInterval)
	defer ticker.Stop()
	var lastRunDate string
	for {
		runStorageAnalyticsTick(ctx, srv, dir, logger, time.Now().UTC(), &lastRunDate)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func loadStorageAnalyticsSettings(dir *directory.SQLDirectory, logger *logging.Logger) (directory.StorageAnalyticsSettings, bool) {
	set, configured, err := dir.GetStorageAnalyticsSettings()
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "storage_analytics.settings_failed", logging.Fields{"err": err.Error()})
		}
		return directory.StorageAnalyticsSettings{}, false
	}
	if !configured {
		return directory.DefaultStorageAnalyticsSettings(), true
	}
	return set, true
}

func runStorageAnalyticsTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time, lastRunDate *string) {
	set, ok := loadStorageAnalyticsSettings(dir, logger)
	today := now.UTC().Format("2006-01-02")
	if !ok || !set.Enabled || *lastRunDate == today || now.UTC().Hour() < set.SnapshotHourUTC {
		return
	}
	release, locked, lErr := dir.TryLock(ctx, directory.LockStorageAnalytics)
	if lErr != nil || !locked {
		return
	}
	defer release()
	if !collectStorageAnalyticsOnce(srv, dir, logger, now) {
		return
	}
	*lastRunDate = today
}

func collectStorageAnalyticsOnce(srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, now time.Time) bool {
	cErr := lifecycle.Contain(func() error {
		res, sErr := storageanalytics.CollectSnapshot(dir, srv.ReadStorageAnalytics, now)
		if sErr != nil {
			return sErr
		}
		if logger != nil {
			logger.Info(logging.Admin, "storage_analytics.snapshot_done", logging.Fields{
				"date": res.SnapshotDate, "mailboxes": res.Mailboxes, "skipped": res.Skipped, "pruned": res.PrunedRows,
			})
		}
		return nil
	})
	if cErr != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "storage_analytics.snapshot_failed", logging.Fields{"err": cErr.Error()})
		}
		return false
	}
	return true
}
