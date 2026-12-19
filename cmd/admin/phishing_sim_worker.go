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
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/phishsim"
)

const phishSimPollInterval = 60 * time.Second

func newPhishingSimDeliverer(dir *directory.SQLDirectory) admin.PhishingSimDeliverFunc {
	return func(_ context.Context, recipient string, raw []byte) error {
		addr, err := mail.ParseAddress(strings.TrimSpace(recipient))
		if err != nil {
			return fmt.Errorf("invalid simulation recipient %q: %w", recipient, err)
		}
		// Empty envelope sender prevents out-of-office auto-replies to simulated sender domains.
		unresolved, dErr := mta.DeliverDirect(dir, "", []string{addr.Address}, raw, time.Now())
		if dErr != nil {
			return dErr
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("unresolved simulation recipient %s", unresolved[0])
		}
		return nil
	}
}

func runPhishingSimScheduler(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) {
	ticker := time.NewTicker(phishSimPollInterval)
	defer ticker.Stop()
	for {
		runPhishingSimTick(ctx, dir, cfg, logger, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runPhishingSimTick(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger, now time.Time) {
	release, ok, err := dir.TryLock(ctx, directory.LockPhishingSim)
	if err != nil || !ok {
		return
	}
	defer release()

	if _, cErr := dir.CompleteExpiredPhishingSimCampaigns(now.Unix()); cErr != nil && logger != nil {
		logger.Warn(logging.Admin, "phishsim.complete_expired_failed", logging.Fields{"err": cErr.Error()})
	}
	due, dErr := dir.ListDuePhishingSimCampaigns(now.Unix())
	if dErr != nil {
		if logger != nil {
			logger.Warn(logging.Admin, "phishsim.list_due_failed", logging.Fields{"err": dErr.Error()})
		}
		return
	}
	deps := phishsim.Deps{
		Store:       dir,
		Deliver:     newPhishingSimDeliverer(dir),
		DefaultHost: cfg.ServerHostname(),
		Now:         func() time.Time { return now },
	}
	for i := range due {
		if ctx.Err() != nil {
			return
		}
		launchDueCampaign(ctx, deps, due[i].ID, logger)
	}
}

func launchDueCampaign(ctx context.Context, deps phishsim.Deps, campID int64, logger *logging.Logger) {
	err := lifecycle.Contain(func() error {
		_, lErr := phishsim.LaunchCampaign(ctx, deps, campID)
		return lErr
	})
	if err != nil && logger != nil {
		logger.Warn(logging.Admin, "phishsim.launch_failed", logging.Fields{"campaign_id": campID, "err": err.Error()})
	}
}
