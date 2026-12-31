// Command ldap runs the hermEX read-only RFC 4511 LDAPv3 / LDAPS GAL export daemon.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/authlimit"
	"hermex/internal/config"
	"hermex/internal/connlimit"
	"hermex/internal/directory"
	"hermex/internal/health"
	"hermex/internal/ldapauth"
	"hermex/internal/ldapserver"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/oauth2auth"
	"hermex/internal/observability"
	"hermex/internal/proxyproto"
	"hermex/internal/reload"
	"hermex/internal/tlscert"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, db, dir, logger, logClose := openDirectory(*cfgPath)
	srv := &ldapserver.Server{
		Dir:      dir,
		Auth:     dir,
		Hostname: cfg.Hostname,
		Logger:   logger,
		Limiter:  authlimit.New(0, 0, 0),
	}
	authlimit.Apply("hermex-ldap", logger, srv.Limiter, dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-ldap", logger, srv.Limiter, dir.GetLoginLockoutSettings)

	conns := connlimit.New()
	connlimit.Apply("hermex-ldap", logger, conns, dir.GetConnLimitSettings)
	go connlimit.RunMaintenance("hermex-ldap", logger, conns, dir.GetConnLimitSettings)
	srv.SetConnLimiter(conns)

	provider := startTLS(cfg, dir, logger, srv)
	listenLDAP(cfg, srv)
	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "ldap", "ldap_addr": cfg.LDAPAddr, "ldaps_addr": cfg.LDAPSAddr})
	reloader := reload.New(reload.Options{
		Daemon:      "ldap",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-ldap", logger, srv.Limiter, dir.GetLoginLockoutSettings) },
			func() { connlimit.Apply("hermex-ldap", logger, conns, dir.GetConnLimitSettings) },
			func() {
				if err := provider.Refresh(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.TLS, Name: "certificate.reload", Err: err.Error()})
				}
			},
		},
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)
	runUntilSignal(cfg, db, dir, logger, provider, reloader, srv, logClose)
}

func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-ldap: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-ldap: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-ldap: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-ldap: schema: %v", err)
	}
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-ldap", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-ldap", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger, srv *ldapserver.Server) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-ldap: tls: %v", err)
	}
	if provider.TLSEnabled() {
		tc, err := provider.TLSConfig()
		if err != nil {
			log.Fatalf("hermex-ldap: tls config: %v", err)
		}
		srv.TLSConfig = tc
		go provider.RunMaintenance()
	}
	return provider
}

func listenLDAP(cfg *config.Config, srv *ldapserver.Server) {
	pp, err := cfg.ProxyProtocolConfig()
	if err != nil {
		log.Fatalf("hermex-ldap: proxy protocol: %v", err)
	}
	addr := cfg.LDAPAddr
	if addr == "" {
		addr = ":389"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("hermex-ldap: listen %s: %v", addr, err)
	}
	srv.AddListener(proxyproto.WrapListener(ln, pp))
	log.Printf("hermex-ldap listening on %s", addr)

	if cfg.LDAPSAddr != "" {
		if srv.TLSConfig == nil {
			log.Fatalf("hermex-ldap: ldaps_addr %s requires TLS certificate", cfg.LDAPSAddr)
		}
		raw, err := net.Listen("tcp", cfg.LDAPSAddr)
		if err != nil {
			log.Fatalf("hermex-ldap: listen ldaps %s: %v", cfg.LDAPSAddr, err)
		}
		srv.AddListener(tls.NewListener(proxyproto.WrapListener(raw, pp), srv.TLSConfig))
		log.Printf("hermex-ldap (LDAPS) listening on %s", cfg.LDAPSAddr)
	}
}

func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, reloader *reload.Coordinator, srv *ldapserver.Server, logClose func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "ldap", dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{srv, lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("ldap"), "ldap", checks...)...)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, logClose, db.Close, func() error { obsClose(); return nil }); err != nil {
		log.Fatalf("hermex-ldap: %v", err)
	}
}
