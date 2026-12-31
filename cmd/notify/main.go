// Command notify runs the hermEX central push-notification relay: a tiny HTTP
// server that fans mailbox-change wake signals from the writer daemons out to the
// long-poll consumers over Server-Sent Events. It holds no database and no mailbox
// store, it is a pure in-memory relay, so it starts instantly and depends on
// nothing. The mail path never hard-depends on it: when it is down, producers fail
// their publish silently and consumers fall back to polling.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/health"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mobilepush"
	"hermex/internal/notifyd"
	"hermex/internal/observability"
	"hermex/internal/reload"
	"hermex/internal/serve"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("hermex-notify: %v", err)
	}
	// The relay serves nobody without a shared secret. Both endpoints are gated by
	// the same check, and subscribing alone reveals which mailbox is receiving and
	// reading mail, so refusing to start is the only safe reading of "unset": an
	// insecure mode must never be what an omitted field gets you.
	if err := validateConfig(cfg); err != nil {
		log.Fatalf("hermex-notify: %v", err)
	}
	logger, logClose := logging.Build("hermex-notify", cfg.LogDSN(), cfg.LogSpillDir)
	db, dir, busErr := openNotifyBus(cfg, logger)
	if busErr != nil {
		log.Fatalf("hermex-notify: %v", busErr)
	}

	srv := notifyd.New(cfg.NotifySecret, logger).WithBus(dir)
	pushWake := make(chan struct{}, 1)
	srv.SetOnPublish(func(notifyd.Event) {
		select {
		case pushWake <- struct{}{}:
		default:
		}
	})
	pushDispatcher := mobilepush.NewDispatcher(dir, cfg.Hostname, []byte(cfg.WebmailSecret), logger)
	addr := notifyAddr(cfg)
	// No rate limiter here: the relay holds no database to read the settings from,
	// and it is reachable only from the other daemons on the internal network. Its
	// consumers hold one long-lived SSE stream each, not a request stream.
	hs, err := serve.New(addr, srv.Handler(), cfg, logger, logging.Notify, nil)
	if err != nil {
		log.Fatalf("hermex-notify: %v", err)
	}

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "notify", "addr": addr})

	reloader := reload.New(reload.Options{
		Daemon:      "notify",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "notify", dir, logger)
	log.Printf("hermex-notify listening on %s", addr)
	comps := append([]lifecycle.Component{hs, srv.BusComponent(), pushDispatcher.WorkerComponent(pushWake), lifecycle.Loop(reloader.Run)}, health.Components(cfg.HealthAddrFor("notify"), "notify")...)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, db.Close, logClose, func() error { obsClose(); return nil }); err != nil {
		log.Fatalf("hermex-notify: %v", err)
	}
}

func openNotifyBus(cfg *config.Config, logger *logging.Logger) (*sql.DB, *directory.SQLDirectory, error) {
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		return nil, nil, err
	}
	if err := db.Ping(); err != nil {
		return nil, nil, errors.Join(err, db.Close())
	}
	dir := directory.NewSQL(db)
	dir.SetKeySecret(cfg.KeyWrapSecret())
	dir.SetLogger(logger)
	if err := dir.EnsureSchema(); err != nil {
		return nil, nil, errors.Join(err, db.Close())
	}
	return db, dir, nil
}

// validateConfig ensures that the shared notify_secret is present before starting.
// The relay serves nobody without a shared secret. Both endpoints are gated by
// the same check, and subscribing alone reveals which mailbox is receiving and
// reading mail, so refusing to start is the only safe reading of "unset".
func validateConfig(cfg *config.Config) error {
	if cfg.NotifySecret == "" {
		return errors.New("notify_secret is required")
	}
	return nil
}

// notifyAddr returns the configured listening address or defaults to :8080.
func notifyAddr(cfg *config.Config) string {
	if cfg.NotifyAddr != "" {
		return cfg.NotifyAddr
	}
	return ":8080"
}
