// Command jmap runs the hermEX RFC 8620/8621/9661/9219 JMAP HTTP daemon.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/dkimsign"
	"hermex/internal/health"
	"hermex/internal/httplimit"
	"hermex/internal/jmap"
	"hermex/internal/ldapauth"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/meeting"
	"hermex/internal/mta"
	"hermex/internal/notify"
	"hermex/internal/oauth2auth"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/relay"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/sendas"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, db, dir, logger, logClose := openDirectory(*cfgPath)
	objectstore.SetDefaultLogger(logger)
	mta.SetDefaultLogger(logger)

	mta.EnableScanning(cfg.ClamdAddr, dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableArchivePolicy(dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableTransportRules(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableCentralSignatures(dir, logger)
	mta.EnableJournaling(dir, cfg.Hostname, logger)
	mta.EnableDLP(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableSensitivity(dir, logger)
	mta.EnableAntiBEC(dir, logger)
	mta.EnablePriorityLanes(dir, logger)
	mta.EnableVERP(dir, cfg.KeyWrapSecret(), cfg.Hostname, logger)
	mta.EnableSMIMELifecycle(dir, dir, []byte(cfg.WebmailSecret), logger)
	mta.EnableMessageTrace(dir, cfg.NodeIDValue(), "jmap", logger)
	mta.EnableSieve(dir, logger)
	router := cluster.NewRouter(cfg.NodeIDValue(), cfg.ClusterEdgeOnly, dir, dir, logger)
	health.SetDrainStateProvider(router.LocalDrainState)
	router.SetDomainLookup(dir)
	router.SetHealthProber(cfg.InternalPodSecretBytes(), dir)
	mta.EnableClusterDelivery(router, cfg.InternalPodSecretBytes(), logger)
	bridge := podbridge.NewClient(router, cfg.InternalPodSecretBytes(), logger)
	router.SetFailoverHandler(replication.NewEngine(dir, router, bridge, cfg, cfg.NodeIDValue(), logger).TryAutoFailover)
	dir.SetClusterHooks(bridge)
	sendas.EnableClusterBridge(bridge)
	mta.EnablePodBridge(bridge)

	spool := openSpool(cfg, dir, logger)
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)

	srv := jmap.NewServer(dir, dir, dir, cfg.Hostname)
	srv.IRM = dir
	srv.Logger = logger
	srv.Limiter = authlimit.New(0, 0, 0)
	authlimit.Apply("hermex-jmap", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-jmap", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	srv.SetSpool(spool)
	srv.SetPushSecret(cfg.DigestSecret)
	srv.SetNotify(notify.EnableConsumer(cfg.NotifyURL, cfg.NotifySecret, logger))

	mta.StartOutboundLimiter("hermex-jmap", logger, dir.GetOutboundSettings)
	mta.StartAutoReply("hermex-jmap", logger, dir.GetAutoReplySettings)
	meeting.InstallDeliveryHooks(logger)
	mta.StartMessageSizeLimit("hermex-jmap", logger, dir.GetMessageSizeSettings)

	httpLimiter := httplimit.NewLimiter()
	httplimit.Apply("hermex-jmap", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go httplimit.RunMaintenance("hermex-jmap", logger, httpLimiter, dir.GetHTTPRateLimitSettings)

	addr := cfg.JMAPAddr
	if addr == "" {
		addr = ":8080"
	}
	provider := startTLS(cfg, dir, logger)
	hs, err := serve.New(addr, srv.Handler(), provider, logger, logging.JMAP, httpLimiter)
	if err != nil {
		log.Fatalf("hermex-jmap: %v", err)
	}

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "jmap", "addr": addr})
	log.Printf("hermex-jmap listening on %s", addr)
	reloader := reload.New(reload.Options{
		Daemon:      "jmap",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-jmap", logger, srv.Limiter, dir.GetLoginLockoutSettings) },
			func() { httplimit.Apply("hermex-jmap", logger, httpLimiter, dir.GetHTTPRateLimitSettings) },
			func() {
				if err := provider.Refresh(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.TLS, Name: "certificate.reload", Err: err.Error()})
				}
			},
			func() {
				if err := router.RefreshHASettings(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.ha.reload", Err: err.Error()})
				}
			},
		},
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)
	runUntilSignal(cfg, db, dir, logger, provider, router, reloader, srv, hs, spool.Close, logClose)
}

func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-jmap: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-jmap: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-jmap: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-jmap: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-jmap", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-jmap", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

func openSpool(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *relay.Spool {
	spool, err := relay.OpenMariaDB(cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-jmap: open relay spool: %v", err)
	}
	spool.Signer = &dkimsign.Signer{Keys: dir, Logger: logger}
	return spool
}

func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-jmap: tls: %v", err)
	}
	if provider.TLSEnabled() {
		go provider.RunMaintenance()
	}
	return provider
}

func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, router *cluster.Router, reloader *reload.Coordinator, srv *jmap.Server, hs lifecycle.Component, cleanups ...func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "jmap", dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{hs, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run), lifecycle.Loop(srv.StartPushWorker)},
		health.Components(cfg.HealthAddrFor("jmap"), "jmap", checks...)...)
	cleanups = append(cleanups, db.Close, func() error { obsClose(); return nil })
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, cleanups...); err != nil {
		log.Fatalf("hermex-jmap: %v", err)
	}
}
