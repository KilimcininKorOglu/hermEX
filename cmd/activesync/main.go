// Command activesync runs the hermEX Exchange ActiveSync (EAS) HTTP server: it
// authenticates users against the directory database with HTTP Basic and serves
// the MS-ASHTTP endpoint plus mobilesync Autodiscover, syncing their mailbox to
// phones over MS-ASCMD/MS-ASWBXML.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/activesync"
	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/federation"
	"hermex/internal/health"
	"hermex/internal/httplimit"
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
	objectstore.SetDefaultLogger(logger) // store infra failures route to the central log
	mta.SetDefaultLogger(logger)         // post-delivery pass failures route to the central log

	// Antivirus: install the package-level scanner from clamd_addr (a no-op when
	// unset), so authenticated submissions are scanned before relay.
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
	mta.EnableMessageTrace(dir, cfg.NodeIDValue(), "activesync", logger)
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

	// Push notifications: publish this daemon's own mailbox writes, and subscribe so
	// a held Ping wakes the instant a change lands instead of on its cadence. No-ops
	// when notify_url is empty.
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)

	srv := activesync.NewServer(dir, dir, cfg.Hostname)
	srv.Logger = logger
	srv.IRM = dir
	srv.KeySecret = cfg.KeyWrapSecret()
	srv.SetBridge(bridge)
	fed := federation.NewService(dir, dir, ews.FederationCalendarReader)
	fed.Bridge = bridge
	fed.Logger = logger
	srv.SetFederation(fed)
	// Failed-login throttle: an account that piles up failed logins is locked
	// out for the window the operator configured, so a client cannot guess
	// passwords unbounded (nor keep the daemon busy hashing them).
	srv.Limiter = authlimit.New(0, 0, 0)
	authlimit.Apply("hermex-activesync", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-activesync", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	srv.SetNotify(notify.EnableConsumer(cfg.NotifyURL, cfg.NotifySecret, logger))
	spool := openSpool(cfg)
	srv.Spool = spool
	// Record live-session telemetry for the admin mobile-devices monitor.
	srv.Sessions = dir
	// ActiveSync request-body cap: read at startup and re-read every minute so an
	// admin's change applies without a restart; 0 keeps the built-in default.
	applyActiveSyncSizeLimit(logger, dir.GetSizeLimits, activesync.SetMaxRequestBody, activesync.SetMaxFreeBusyTargets)
	go runActiveSyncSizeMaintenance(logger, dir.GetSizeLimits, activesync.SetMaxRequestBody, activesync.SetMaxFreeBusyTargets)
	addr := orDefault(cfg.ActiveSyncAddr, ":8080")
	// Outbound abuse limiting: this daemon queues external mail through
	// DeliverAndRelay, so a compromised account must meet the same per-account
	// recipient cap SMTP submission enforces. It starts disabled and follows the
	// stored settings without a restart.
	mta.StartOutboundLimiter("hermex-activesync", logger, dir.GetOutboundSettings)
	mta.StartAutoReply("hermex-activesync", logger, dir.GetAutoReplySettings)
	// A meeting message this daemon delivers to a local mailbox gets the same
	// delivery-time processing the MTA applies.
	meeting.InstallDeliveryHooks(logger)
	// The operator's inbound message size limit applies to this daemon's sends
	// too: SMTP refuses an oversized message during DATA, and nothing here ever
	// reaches an SMTP session.
	mta.StartMessageSizeLimit("hermex-activesync", logger, dir.GetMessageSizeSettings)
	// Per-client HTTP request limiter: read the stored settings at startup and
	// re-read them every minute, so an operator's change applies without a restart.
	// It is off until an operator enables it, and any read failure leaves it as it
	// is, so a settings problem never starts throttling clients.
	httpLimiter := httplimit.NewLimiter()
	httplimit.Apply("hermex-activesync", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go httplimit.RunMaintenance("hermex-activesync", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	provider := startTLS(cfg, dir, logger)
	hs, err := serve.New(addr, srv.Handler(), provider, logger, logging.ActiveSync, httpLimiter)
	if err != nil {
		log.Fatalf("hermex-activesync: %v", err)
	}

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "activesync", "addr": addr})
	log.Printf("hermex-activesync listening on %s", addr)
	reloader := reload.New(reload.Options{
		Daemon:      "activesync",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-activesync", logger, srv.Limiter, dir.GetLoginLockoutSettings) },
			func() { httplimit.Apply("hermex-activesync", logger, httpLimiter, dir.GetHTTPRateLimitSettings) },
			func() { reloadRefreshTLS(logger, "activesync", provider) },
			func() { reloadRefreshHA(logger, "activesync", router) },
		},
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)
	runUntilSignal(cfg, db, dir, logger, provider, router, reloader, hs, spool.Close, logClose)
}

func reloadRefreshTLS(logger *logging.Logger, daemon string, p *tlscert.Provider) {
	if err := p.Refresh(); err != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.TLS, Name: "certificate.reload", Fields: logging.Fields{"daemon": daemon}, Err: err.Error()})
	}
}

func reloadRefreshHA(logger *logging.Logger, daemon string, r *cluster.Router) {
	if err := r.RefreshHASettings(); err != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.ha.reload", Fields: logging.Fields{"daemon": daemon}, Err: err.Error()})
	}
}

// orDefault returns v, or fallback when v is empty.
func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// openDirectory loads the config, opens the directory database and builds the
// logger. Every failure here is fatal: the daemon cannot serve a device without the
// accounts behind it.
func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-activesync: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-activesync: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-activesync: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-activesync: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-activesync", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-activesync", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

// openSpool opens the shared relay spool the MTA drains. External recipients of
// SendMail are enqueued there; without it ActiveSync would send local-only.
func openSpool(cfg *config.Config) *relay.Spool {
	spool, err := relay.OpenMariaDB(cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-activesync: open relay spool: %v", err)
	}
	return spool
}

// startTLS resolves the serving certificate: the config-file cert as a fallback,
// overridden by an admin-uploaded cert the provider polls for, so a renewal applies
// without a restart.
func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-activesync: tls: %v", err)
	}
	if provider.TLSEnabled() {
		go provider.RunMaintenance()
	}
	return provider
}

// runUntilSignal starts the session purge and serves until a shutdown signal arrives,
// then drains the server and runs the cleanups in order.
func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, router *cluster.Router, reloader *reload.Coordinator, hs lifecycle.Component, cleanups ...func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "activesync", dir, logger)
	go purgeSessionsLoop(ctx, dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		// Report the serving certificate's remaining validity, so a renewal that
		// failed shows as degraded before clients start failing handshakes.
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{hs, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("activesync"), "activesync", checks...)...)
	cleanups = append(cleanups, db.Close, func() error { obsClose(); return nil })
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, cleanups...); err != nil {
		log.Fatalf("hermex-activesync: %v", err)
	}
}

// applyActiveSyncSizeLimit reads the stored ActiveSync request-body cap and applies it.
// A missing row or a read error leaves the cap unchanged, so a settings failure never
// shrinks it unexpectedly.
func applyActiveSyncSizeLimit(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), setRequestBody, setFreeBusyTargets func(int64)) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-activesync", "size-limits", "leaving the request cap unchanged", err)
		return
	}
	if !found {
		return
	}
	setRequestBody(s.ActiveSyncRequestBytes)
	setFreeBusyTargets(s.FreeBusyMaxTargets)
}

// runActiveSyncSizeMaintenance re-applies the ActiveSync request-body cap every minute
// so an admin change takes effect without a restart. It runs until the process exits.
func runActiveSyncSizeMaintenance(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), setRequestBody, setFreeBusyTargets func(int64)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyActiveSyncSizeLimit(logger, read, setRequestBody, setFreeBusyTargets)
	}
}

// purgeSessionsLoop sweeps aged live-session telemetry rows once a minute until
// the daemon shuts down, keeping the active_sessions table from growing without
// bound. The read path already hides stale rows by age, so a missed sweep is
// harmless, failures are logged, not fatal.
func purgeSessionsLoop(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := dir.PurgeStaleSessions(time.Now().Unix()); err != nil {
				logger.Info(logging.ActiveSync, "session.purge.fail", logging.Fields{"error": err.Error()})
			}
		}
	}
}
