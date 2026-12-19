package main

import (
	"context"
	"time"

	"hermex/internal/admin"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
)

const spfFlattenerPollInterval = 15 * time.Minute

func runSPFFlattenerWorker(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger) {
	ticker := time.NewTicker(spfFlattenerPollInterval)
	defer ticker.Stop()
	for {
		runSPFFlattenerTick(ctx, srv, dir, logger, time.Now().UTC().Unix())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runSPFFlattenerTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, logger *logging.Logger, nowUnix int64) {
	release, ok, err := dir.TryLock(ctx, directory.LockSPFFlattener)
	if err != nil || !ok {
		return
	}
	defer release()
	due, err := dir.ListDueSPFFlatteners(nowUnix, 50)
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "spf_flattener.list_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	for i := range due {
		refreshOneSPFFlattener(ctx, srv, logger, due[i])
	}
}

func refreshOneSPFFlattener(ctx context.Context, srv *admin.Server, logger *logging.Logger, fl directory.DomainSPFFlattener) {
	refreshErr := lifecycle.Contain(func() error {
		updated, drift, rErr := srv.RefreshSPFFlattener(ctx, fl, "system")
		if rErr == nil && drift && logger != nil {
			logger.Warn(logging.Admin, "spf_flattener.drift_detected", logging.Fields{
				"domain": updated.Domain, "lookup_count": updated.LookupCount, "ip_hash": updated.IPHash,
			})
		}
		return rErr
	})
	if refreshErr != nil && logger != nil {
		logger.Warn(logging.Admin, "spf_flattener.refresh_failed", logging.Fields{"domain": fl.Domain, "err": refreshErr.Error()})
	}
}
