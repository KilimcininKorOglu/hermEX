// Command sieve runs the hermEX RFC 5804 ManageSieve daemon on TCP port 4190.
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

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/health"
	"hermex/internal/ldapauth"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/managesieve"
	"hermex/internal/notify"
	"hermex/internal/oauth2auth"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/proxyproto"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/tlscert"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, db, dir, logger, logClose := openDirectory(*cfgPath)
	objectstore.SetDefaultLogger(logger)

	addr, ln := listenSieve(cfg)
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)
	router := cluster.NewRouter(cfg.NodeIDValue(), cfg.ClusterEdgeOnly, dir, dir, logger)
	health.SetDrainStateProvider(router.LocalDrainState)
	router.SetDomainLookup(dir)
	router.SetHealthProber(cfg.InternalPodSecretBytes(), dir)
	router.SetFailoverHandler(replication.NewEngine(dir, router, nil, cfg, cfg.NodeIDValue(), logger).TryAutoFailover)

	srv := &managesieve.Server{
		Auth:           dir,
		Dir:            dir,
		Cluster:        router,
		InternalSecret: cfg.InternalPodSecretBytes(),
		Hostname:       cfg.Hostname,
		Logger:         logger,
		Limiter:        authlimit.New(0, 0, 0),
	}
	authlimit.Apply("hermex-sieve", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-sieve", logger, srv.Limiter, dir.GetLoginLockoutSettings)

	conns := connlimit.New()
	connlimit.Apply("hermex-sieve", logger, conns, dir.GetConnLimitSettings)
	go connlimit.RunMaintenance("hermex-sieve", logger, conns, dir.GetConnLimitSettings)
	srv.SetConnLimiter(conns)

	provider := startTLS(cfg, dir, logger, srv)
	srv.AddListener(ln)
	log.Printf("hermex-sieve listening on %s", addr)

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "sieve", "addr": addr})
	reloader := reload.New(reload.Options{
		Daemon:      "sieve",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-sieve", logger, srv.Limiter, dir.GetLoginLockoutSettings) },
			func() { connlimit.Apply("hermex-sieve", logger, conns, dir.GetConnLimitSettings) },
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
	runUntilSignal(cfg, db, dir, logger, provider, reloader, srv, router, logClose)
}

func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-sieve: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-sieve: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-sieve: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-sieve: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-sieve", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-sieve", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

func listenSieve(cfg *config.Config) (string, net.Listener) {
	pp, err := cfg.ProxyProtocolConfig()
	if err != nil {
		log.Fatalf("hermex-sieve: proxy protocol: %v", err)
	}
	addr := cfg.SieveAddr
	if addr == "" {
		addr = ":4190"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("hermex-sieve: listen %s: %v", addr, err)
	}
	return addr, proxyproto.WrapListener(ln, pp)
}

func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger, srv *managesieve.Server) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-sieve: tls: %v", err)
	}
	if provider.TLSEnabled() {
		tc, err := provider.TLSConfig()
		if err != nil {
			log.Fatalf("hermex-sieve: tls config: %v", err)
		}
		srv.TLSConfig = tc
		go provider.RunMaintenance()
	}
	return provider
}

func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, reloader *reload.Coordinator, srv *managesieve.Server, router *cluster.Router, logClose func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "sieve", dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{srv, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("sieve"), "sieve", checks...)...)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, logClose, db.Close, func() error { obsClose(); return nil }); err != nil {
		log.Fatalf("hermex-sieve: %v", err)
	}
}
