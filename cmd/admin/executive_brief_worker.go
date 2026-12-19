package main

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"hermex/internal/admin"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/execbrief"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/relay"
)

const execBriefPollInterval = 60 * time.Second

func newExecutiveBriefMailSender(dir *directory.SQLDirectory, cfg *config.Config) admin.ExecutiveBriefMailFunc {
	return func(_ context.Context, to string, raw []byte) error {
		addr, err := mail.ParseAddress(strings.TrimSpace(to))
		if err != nil {
			return fmt.Errorf("invalid executive brief recipient %q: %w", to, err)
		}
		host := strings.TrimSpace(cfg.ServerHostname())
		if host == "" {
			host = "localhost"
		}
		from := "security-brief@" + host
		var sp *relay.Spool
		if dsn := strings.TrimSpace(cfg.RelayDSN()); dsn != "" {
			opened, oErr := relay.OpenMariaDB(dsn)
			if oErr == nil {
				sp = opened
				defer closeLogged("executive brief relay spool", sp)
			}
		}
		unresolved, dErr := mta.DeliverAndRelay(dir, sp, from, []string{addr.Address}, raw, time.Now())
		if dErr != nil {
			return dErr
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("unresolved executive brief recipient %s", unresolved[0])
		}
		return nil
	}
}

func runExecutiveBriefScheduler(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) {
	ticker := time.NewTicker(execBriefPollInterval)
	defer ticker.Stop()
	var lastSnapDate string
	for {
		runExecutiveBriefTick(ctx, srv, dir, cfg, logger, time.Now().UTC(), &lastSnapDate)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runExecutiveBriefTick(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger, now time.Time, lastSnapDate *string) {
	release, ok, err := dir.TryLock(ctx, directory.LockExecutiveBrief)
	if err != nil || !ok {
		return
	}
	defer release()

	today := now.UTC().Format("2006-01-02")
	if *lastSnapDate != today {
		captureDailyQuotaSnapshots(ctx, srv, dir, now, logger)
		*lastSnapDate = today
	}
	runDueExecutiveBriefs(ctx, srv, dir, cfg, logger, now)
}

func captureDailyQuotaSnapshots(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, now time.Time, logger *logging.Logger) {
	err := lifecycle.Contain(func() error {
		_, bErr := execbrief.Build(ctx, execbrief.Deps{
			Dir: dir, Now: func() time.Time { return now },
			Quota: adminQuotaReader(srv),
		}, execbrief.BuildOptions{
			ScopeType: directory.ExecutiveBriefScopeGlobal, ScopeID: 0,
			LookbackDays: 7, LiveDNSChecks: false, SaveSnapshot: true,
		})
		return bErr
	})
	if err != nil && logger != nil {
		logger.Warn(logging.Admin, "execbrief.snapshot_failed", logging.Fields{"err": err.Error()})
	}
}

func adminQuotaReader(srv *admin.Server) execbrief.QuotaFunc {
	if srv == nil {
		return nil
	}
	return srv.ReadMailboxQuotaBytes
}

func runDueExecutiveBriefs(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, _ *config.Config, logger *logging.Logger, now time.Time) {
	due, err := dir.ListDueExecutiveBriefPolicies(now.Unix())
	if err != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "execbrief.list_due_failed", logging.Fields{"err": err.Error()})
		}
		return
	}
	for i := range due {
		if ctx.Err() != nil {
			return
		}
		runOneDueExecutiveBrief(ctx, srv, dir, due[i], logger, now)
	}
}

func runOneDueExecutiveBrief(ctx context.Context, srv *admin.Server, dir *directory.SQLDirectory, pol directory.ExecutiveBriefPolicy, logger *logging.Logger, now time.Time) {
	nextAt := directory.ComputeNextExecutiveBriefRun(pol.DayOfWeek, pol.HourUTC, pol.MinuteUTC, now)
	err := lifecycle.Contain(func() error {
		run, _, rErr := srv.ExecuteExecutiveBrief(ctx, dir, pol, "scheduled", "scheduler", true)
		if rErr != nil {
			return rErr
		}
		return dir.MarkExecutiveBriefPolicyRun(pol.ID, run.Status, run.ErrorText, run.CreatedAt, nextAt)
	})
	if err != nil {
		if mErr := dir.MarkExecutiveBriefPolicyRun(pol.ID, "failed", err.Error(), now.Unix(), nextAt); mErr != nil && logger != nil {
			logger.Warn(logging.Admin, "execbrief.mark_failed", logging.Fields{"policy": pol.ID, "err": mErr.Error()})
		}
		if logger != nil {
			logger.Warn(logging.Admin, "execbrief.run_failed", logging.Fields{"policy": pol.ID, "err": err.Error()})
		}
	}
}
