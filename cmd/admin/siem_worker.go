package main

import (
	"context"
	"os"
	"strings"
	"time"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/siem"
)

func siemHostFromConfig(cfg *config.Config) string {
	if cfg != nil {
		if h := strings.TrimSpace(cfg.ServerHostname()); h != "" {
			return h
		}
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return "hermex"
}

func runSIEMStreamer(ctx context.Context, dir *directory.SQLDirectory, cfg *config.Config, logger *logging.Logger) {
	host := siemHostFromConfig(cfg)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			runSIEMStreamPass(ctx, dir, host, logger)
		}
	}
}

func runSIEMStreamPass(ctx context.Context, dir *directory.SQLDirectory, host string, logger *logging.Logger) {
	if err := lifecycle.Contain(func() error {
		unlock, locked, lerr := dir.TryLock(ctx, directory.LockSIEMStream)
		if lerr != nil || !locked {
			return lerr
		}
		defer unlock()
		rep, err := siem.StreamDue(ctx, dir, host, time.Now().Unix())
		if err != nil {
			return err
		}
		if (rep.EventsSent > 0 || rep.SinksFailed > 0) && logger != nil {
			logger.Info(logging.Admin, "siem.stream", logging.Fields{
				"sinks_processed": rep.SinksProcessed,
				"events_sent":     rep.EventsSent,
				"sinks_failed":    rep.SinksFailed,
				"sinks_paused":    rep.SinksPaused,
			})
		}
		return nil
	}); err != nil && logger != nil {
		logger.Error(logging.Admin, "siem.stream.error", logging.Fields{"err": err.Error()})
	}
}
