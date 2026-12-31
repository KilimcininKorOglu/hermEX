// Command imap runs the hermEX IMAP retrieval daemon: it authenticates users
// against the directory database and serves their mailboxes over RFC 3501.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/dkimsign"
	"hermex/internal/health"
	"hermex/internal/imap"
	"hermex/internal/ldapauth"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/notify"
	"hermex/internal/oauth2auth"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/proxyproto"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, db, dir, logger, logClose := openDirectory(*cfgPath)
	objectstore.SetDefaultLogger(logger) // store infra failures route to the central log

	addr, ln := listenIMAP(cfg)
	// Push notifications: publish this daemon's own mailbox writes, and subscribe so
	// an IDLE-ing client wakes the instant its mailbox changes instead of on the IDLE
	// poll cadence. No-ops when notify_url is empty.
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)

	// Antivirus: install the package-level scanner from clamd_addr (a no-op when
	// unset), so an APPEND cannot park malware in a mailbox unscanned. Every other
	// daemon that stores client-supplied content already does this.
	mta.EnableScanning(cfg.ClamdAddr, dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableArchivePolicy(dir, cfg.QuarantinePath, cfg.Hostname, logger)
	router := cluster.NewRouter(cfg.NodeIDValue(), cfg.ClusterEdgeOnly, dir, dir, logger)
	health.SetDrainStateProvider(router.LocalDrainState)
	router.SetDomainLookup(dir)
	router.SetHealthProber(cfg.InternalPodSecretBytes(), dir)
	bridge := podbridge.NewClient(router, cfg.InternalPodSecretBytes(), logger)
	router.SetFailoverHandler(replication.NewEngine(dir, router, bridge, cfg, cfg.NodeIDValue(), logger).TryAutoFailover)
	dir.SetClusterHooks(bridge)
	pub := publicfolder.New(cfg)
	pub.SetBridge(podbridge.NewPublicFolderBridge(bridge))
	spool := openSpool(cfg, dir, logger)
	mta.EnableSieve(dir, logger)
	srv := &imap.Server{
		Auth:           dir,
		Accounts:       dir,
		Cluster:        router,
		Bridge:         bridge,
		InternalSecret: cfg.InternalPodSecretBytes(),
		Hostname:       cfg.Hostname,
		Logger:         logger,
		Pub:            pub,
		Spool:          spool,
		SieveDir:       dir,
		MobilePush:     dir,
		IRM:            dir,
		Limiter:        authlimit.New(0, 0, 0),
	}
	// Failed-login lockout: read the stored tuning at startup and re-read it every
	// minute, so an operator can tighten it during a credential-stuffing wave, or
	// loosen it when legitimate users are being locked out, without a restart.
	authlimit.Apply("hermex-imap", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-imap", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	// Concurrent-connection cap: read the stored tuning at startup and re-read it
	// every minute, so an operator can bound the daemon during a connection flood
	// without a restart. It starts disabled until an operator turns it on.
	conns := connlimit.New()
	connlimit.Apply("hermex-imap", logger, conns, dir.GetConnLimitSettings)
	go connlimit.RunMaintenance("hermex-imap", logger, conns, dir.GetConnLimitSettings)
	srv.SetConnLimiter(conns)
	srv.SetNotify(notify.EnableConsumer(cfg.NotifyURL, cfg.NotifySecret, logger))
	// IMAP literal and command-line caps: read at startup and re-read every minute so
	// an admin's change applies without a restart; 0 keeps the built-in default.
	applyIMAP := func(s directory.SizeLimits) {
		srv.SetMaxLiteralSize(s.IMAPLiteralBytes)
		srv.SetMaxCommandLine(s.IMAPCommandLineBytes)
		srv.SetLiteralPlus(s.IMAPLiteralPlus)
		srv.SetMessageLimit(s.IMAPMessageLimit)
	}
	applyIMAPSizeLimit(logger, dir.GetSizeLimits, applyIMAP)
	go runIMAPSizeMaintenance(logger, dir.GetSizeLimits, applyIMAP)
	provider := startTLS(cfg, dir, logger, srv)
	srv.AddListener(ln)
	log.Printf("hermex-imap listening on %s", addr)
	addImplicitTLS(cfg, provider, srv)

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "imap", "addr": addr})
	reloader := reload.New(reload.Options{
		Daemon:      "imap",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-imap", logger, srv.Limiter, dir.GetLoginLockoutSettings) },
			func() { connlimit.Apply("hermex-imap", logger, conns, dir.GetConnLimitSettings) },
			func() { applyIMAPSizeLimit(logger, dir.GetSizeLimits, applyIMAP) },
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
	runUntilSignal(cfg, db, dir, logger, provider, reloader, srv, router, spool.Close, logClose)
}

// openDirectory loads the config, opens the directory database and builds the
// logger. Every failure here is fatal: the daemon cannot serve a mailbox without
// the accounts behind it.
func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-imap: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-imap: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-imap: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-imap: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-imap", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-imap", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

func mustProxyConfig(cfg *config.Config) proxyproto.Config {
	pp, err := cfg.ProxyProtocolConfig()
	if err != nil {
		log.Fatalf("hermex-imap: proxy protocol: %v", err)
	}
	return pp
}

// listenIMAP opens the plaintext listener on the configured address.
func listenIMAP(cfg *config.Config) (string, net.Listener) {
	addr := cfg.IMAPAddr
	if addr == "" {
		addr = ":143"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("hermex-imap: listen %s: %v", addr, err)
	}
	return addr, proxyproto.WrapListener(ln, mustProxyConfig(cfg))
}

// startTLS resolves the serving certificate: the config-file cert as a fallback,
// overridden by an admin-uploaded cert the provider polls for, so a renewal applies
// without a restart.
func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger, srv *imap.Server) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-imap: tls: %v", err)
	}
	if provider.TLSEnabled() {
		tc, err := provider.TLSConfig()
		if err != nil {
			log.Fatalf("hermex-imap: tls config: %v", err)
		}
		srv.TLSConfig = tc // enables STARTTLS on the plaintext listener
		go provider.RunMaintenance()
	}
	return provider
}

// addImplicitTLS serves the optional implicit-TLS listener (e.g. :993) alongside the
// plaintext one; the stateless server handles both concurrently.
func addImplicitTLS(cfg *config.Config, provider *tlscert.Provider, srv *imap.Server) {
	if !provider.TLSEnabled() || cfg.IMAPSAddr == "" {
		return
	}
	tln, err := serve.TLSListenerWithProxy(cfg.IMAPSAddr, provider, mustProxyConfig(cfg))
	if err != nil {
		log.Fatalf("hermex-imap: implicit TLS on %s: %v", cfg.IMAPSAddr, err)
	}
	srv.AddListener(tln)
	log.Printf("hermex-imap listening on %s (implicit TLS)", cfg.IMAPSAddr)
}

func openSpool(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *relay.Spool {
	spool, err := relay.OpenMariaDB(cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-imap: open relay spool: %v", err)
	}
	spool.Signer = &dkimsign.Signer{Keys: dir, Logger: logger}
	return spool
}

// runUntilSignal serves until a shutdown signal arrives, then drains the server and
// closes the log sink and the directory database.
func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, reloader *reload.Coordinator, srv *imap.Server, router *cluster.Router, cleanups ...func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "imap", dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		// Report the serving certificate's remaining validity, so a renewal that
		// failed shows as degraded before clients start failing handshakes.
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{srv, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("imap"), "imap", checks...)...)
	cleanups = append(cleanups, db.Close, func() error { obsClose(); return nil })
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, cleanups...); err != nil {
		log.Fatalf("hermex-imap: %v", err)
	}
}

// applyIMAPSizeLimit reads the stored IMAP caps and applies them to the server. A
// missing row or a read error leaves them unchanged, so a settings failure never
// shrinks a limit unexpectedly.
func applyIMAPSizeLimit(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), apply func(directory.SizeLimits)) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-imap", "size-limits", "leaving the IMAP caps unchanged", err)
		return
	}
	if !found {
		return
	}
	apply(s)
}

// runIMAPSizeMaintenance re-applies the IMAP caps every minute so an admin change
// takes effect without a restart. It runs until the process exits.
func runIMAPSizeMaintenance(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), apply func(directory.SizeLimits)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyIMAPSizeLimit(logger, read, apply)
	}
}
