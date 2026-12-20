package main

import (
	"context"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/smimelife"
)

func runSMIMELifecycleWorker(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) {
	if cfg == nil || cfg.WebmailSecret == "" {
		return
	}
	mgr := &smimelife.Manager{
		Dir:            dir,
		Accounts:       dir,
		WebmailSecret:  []byte(cfg.WebmailSecret),
		OnEnrollMetric: observability.RecordSMIMEEnrollment,
	}
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		runSMIMELifecyclePass(ctx, dir, mgr, logger)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func runSMIMELifecyclePass(ctx context.Context, dir *directory.SQLDirectory, mgr *smimelife.Manager, logger *logging.Logger) {
	release, locked, err := dir.TryLock(ctx, directory.LockSMIMELifecycle)
	if err != nil || !locked {
		return
	}
	defer release()
	now := time.Now().UTC()
	updateSMIMEExpiringGauge(dir, now)
	count, rerr := mgr.RenewDue(ctx, now)
	if rerr != nil && logger != nil {
		logger.Emit(logging.Event{
			Level: logging.LevelWarn, Subsystem: logging.Admin, Name: "smime.renew.fail",
			Fields: logging.Fields{"renewed": count}, Err: rerr.Error(),
		})
	}
}

func updateSMIMEExpiringGauge(dir *directory.SQLDirectory, now time.Time) {
	certs, err := dir.ListSMIMEUserCerts(0, directory.SMIMECertActive, 500)
	if err != nil {
		return
	}
	cutoff := now.Add(30 * 24 * time.Hour).Unix()
	var expiring int
	for _, c := range certs {
		if c.NotAfter > 0 && c.NotAfter <= cutoff {
			expiring++
		}
	}
	observability.SetSMIMEExpiringCertsGauge(expiring)
}
