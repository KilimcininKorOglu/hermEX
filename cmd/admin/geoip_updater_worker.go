package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const geoipPollInterval = 15 * time.Minute

// runGeoIPUpdaterWorker runs on every pod independently without a cluster lock
// so each pod updates and atomically reloads its own local MMDB file.
func runGeoIPUpdaterWorker(ctx context.Context, srv *admin.Server, logger *logging.Logger) {
	ticker := time.NewTicker(geoipPollInterval)
	defer ticker.Stop()
	for {
		if err := lifecycle.Contain(func() error {
			_, uErr := srv.RunGeoIPUpdate(ctx, time.Now().UTC(), false)
			return uErr
		}); err != nil && logger != nil {
			logger.Warn(logging.Admin, "geoip.worker_failed", logging.Fields{"err": err.Error()})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
