// Command gateway runs the hermEX single-FQDN front door: it terminates TLS and
// reverse-proxies each request to the backend daemon chosen by path prefix, so a
// client reaches autodiscover, EWS, MAPI/HTTP, RPC/HTTP, ActiveSync, DAV and
// webmail through one host.
//
// Like the other daemons it reads the shared config (-config, default
// /etc/hermex/config.json) for the database DSN, the TLS certificate
// (tls_cert/tls_key), central logging, and the hostname; only the gateway-specific
// routing is environment-driven, HERMEX_GATEWAY_ADDR sets the listen address and
// HERMEX_BACKEND_* override the backend base URLs (defaulting to the compose
// service names). TLS is served through the certificate store: an admin-uploaded
// certificate (picked up live on renewal), falling back to the config-file
// certificate, so the front door and the mail daemons present one certificate
// from one source.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/gateway"
	"hermex/internal/health"
	"hermex/internal/httplimit"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/oauth2auth"
	"hermex/internal/observability"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("hermex-gateway: %v", err)
	}

	gw := resolveGateway(cfg)
	addr := gw.addr
	logger, logClose := logging.Build("hermex-gateway", cfg.LogDSN(), cfg.LogSpillDir)

	db, dir := openCertStore(cfg)
	dir.SetOAuthVerifier(oauth2auth.NewVerifier(dir, cfg.Hostname, logger))
	dir.SetLogger(logger)
	podSecret := cfg.InternalPodSecretBytes()
	router := cluster.NewRouter(cfg.NodeIDValue(), cfg.ClusterEdgeOnly, dir, dir, logger)
	health.SetDrainStateProvider(router.LocalDrainState)
	router.SetDomainLookup(dir)
	router.SetHealthProber(podSecret, dir)
	router.SetFailoverHandler(replication.NewEngine(dir, router, nil, cfg, cfg.NodeIDValue(), logger).TryAutoFailover)
	h := routeHandlerWithCluster(gw, gateway.ClusterProxyConfig{
		Router:         router,
		InternalSecret: podSecret,
		WebmailSecret:  []byte(cfg.WebmailSecret),
		Logger:         logger,
	})
	// Serve this server's own MTA-STS policy for mta-sts.<domain> requests before
	// proxying everything else; the front door is the HTTPS host the policy lives on.
	h = withMTASTS(cfg, dir, logger, h)
	h = withAutoconfig(cfg.Hostname, dir, logger, h)
	h = withMobileConfig(cfg.Hostname, cfg.TLSCert, cfg.TLSKey, dir, logger, h)
	h = withSecurityTxt(cfg, dir, logger, h)
	tlsSrc, maintain, err := gatewayTLS(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-gateway: tls: %v", err)
	}
	if tlsSrc.TLSEnabled() {
		// The listening socket is bound by serve.New below, so the TLS-ALPN-01
		// challenge in acme mode reaches it; run the obtain/poll in the background.
		go maintain()
	}

	// Dynamic HTTP/3 (QUIC), TLS ECH key rotation, and CSP/NEL reporting wrapper.
	h3Mgr := newHTTP3Manager(addr, nil, tlsSrc, logger)
	tsCtrl := newTransportSecurityController(dir, tlsSrc, h3Mgr, cfg.Hostname, cfg.AdminHostname, addr, logger)
	h = tsCtrl.wrapHandler(h)
	h3Mgr.handler = h

	// Per-client HTTP request limiter at the front door, keyed on the peer address
	// (the gateway is the outermost hop, so no X-Forwarded-For is trusted here except
	// signed inter-pod cluster hops).
	httpLimiter := httplimit.NewLimiter()
	httplimit.Apply("hermex-gateway", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go httplimit.RunMaintenance("hermex-gateway", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go logging.RunSpillLimit(context.Background(), "hermex-gateway", logger, dir.GetLogSpillLimitMB)
	trustHop := serve.TrustForwardedIf(func(r *http.Request) bool {
		_, _, ok := cluster.InboundHop(r, podSecret, time.Now())
		return ok
	})
	ppCfg, err := cfg.ProxyProtocolConfig()
	if err != nil {
		log.Fatalf("hermex-gateway: proxy protocol: %v", err)
	}
	ppOpt := serve.WithProxyProtocol(ppCfg)
	hs, err := serve.New(addr, h, tlsSrc, logger, logging.Gateway, httpLimiter, serve.FrontDoor(), trustHop, ppOpt)
	if err != nil {
		log.Fatalf("hermex-gateway: %v", err)
	}

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "gateway", "addr": addr})

	reloader := setupGatewayReloader(*cfgPath, cfg, dir, logger, tlsSrc, httpLimiter, router)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "gateway", dir, logger)
	log.Printf("hermex-gateway listening on %s", addr)
	comps := buildGatewayComponents(cfg, logger, tlsSrc, hs, h3Mgr, tsCtrl, router, reloader, httpLimiter, ppOpt)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, logClose, db.Close, func() error { obsClose(); return nil }); err != nil {
		log.Fatalf("hermex-gateway: %v", err)
	}
}

func setupGatewayReloader(cfgPath string, cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger, tlsSrc serve.TLSSource, httpLimiter *httplimit.Limiter, router *cluster.Router) *reload.Coordinator {
	var tlsProv *tlscert.Provider
	if p, ok := tlsSrc.(*tlscert.Provider); ok {
		tlsProv = p
	}
	reloader := reload.New(reload.Options{
		Daemon:      "gateway",
		ConfigPath:  cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         tlsProv,
		OnRefresh: []func(){
			func() { httplimit.Apply("hermex-gateway", logger, httpLimiter, dir.GetHTTPRateLimitSettings) },
			func() {
				if tlsProv != nil {
					if err := tlsProv.Refresh(); err != nil {
						logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.TLS, Name: "certificate.reload", Err: err.Error()})
					}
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
	return reloader
}

func buildGatewayComponents(
	cfg *config.Config,
	logger *logging.Logger,
	tlsSrc serve.TLSSource,
	hs lifecycle.Component,
	h3Mgr *http3Manager,
	tsCtrl *transportSecurityController,
	router *cluster.Router,
	reloader *reload.Coordinator,
	httpLimiter *httplimit.Limiter,
	ppOpt serve.Option,
) []lifecycle.Component {
	var checks []health.Check
	if p, ok := tlsSrc.(*tlscert.Provider); ok && p.TLSEnabled() {
		checks = append(checks, tlscert.ExpiryCheck(p))
	}
	comps := append([]lifecycle.Component{hs, h3Mgr, lifecycle.Loop(tsCtrl.Run), lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("gateway"), "gateway", checks...)...)
	if cfg.GatewayHTTPAddr != "" {
		// Plain-HTTP listener that only redirects to https, so a bare name or an
		// http:// link reaches the TLS front door.
		rs, err := serve.New(cfg.GatewayHTTPAddr, httpsRedirect(), plainHTTP{}, logger, logging.Gateway, httpLimiter, serve.FrontDoor(), ppOpt)
		if err != nil {
			log.Fatalf("hermex-gateway: http redirect: %v", err)
		}
		comps = append(comps, rs)
	}
	return comps
}

// routeHandler builds the longest-prefix proxy handler for every protocol the
// front door fronts.
//
// Both EWS and ActiveSync serve /autodiscover/autodiscover.xml; the gateway routes
// it to EWS, which answers in the mobilesync schema when the device asks for it.
func routeHandler(gw gatewaySettings) http.Handler {
	return routeHandlerWithCluster(gw, gateway.ClusterProxyConfig{})
}

func routeHandlerWithCluster(gw gatewaySettings, clusterCfg gateway.ClusterProxyConfig) http.Handler {
	routes := []gateway.Route{
		{Prefix: "/mapi/", Target: gw.backendMapi},
		{Prefix: "/rpc/", Target: gw.backendMapi},
		{Prefix: "/rpcwithcert/", Target: gw.backendMapi},
		{Prefix: "/ews/", Target: gw.backendEws},
		{Prefix: "/.well-known/hermex-federation", Target: gw.backendEws},
		{Prefix: "/autodiscover/", Target: gw.backendEws},
		{Prefix: "/oab/", Target: gw.backendEws},
		{Prefix: "/microsoft-server-activesync", Target: gw.backendActiveSync},
		{Prefix: "/.well-known/carddav", Target: gw.backendDav},
		{Prefix: "/.well-known/caldav", Target: gw.backendDav},
		{Prefix: "/dav/", Target: gw.backendDav},
		{Prefix: "/.well-known/jmap", Target: gw.backendJmap},
		{Prefix: "/jmap/", Target: gw.backendJmap},
		// OpenPGP Web Key Directory (WKD), read-only HKP keyserver, and OAuth2/OIDC endpoints served by webmail.
		{Prefix: "/.well-known/openpgpkey/", Target: gw.backendWebmail},
		{Prefix: "/.well-known/pks/", Target: gw.backendWebmail},
		{Prefix: "/pks/", Target: gw.backendWebmail},
		{Prefix: "/.well-known/oauth-authorization-server", Target: gw.backendWebmail},
		{Prefix: "/.well-known/oauth-protected-resource", Target: gw.backendWebmail},
		{Prefix: "/mcp/user", Target: gw.backendWebmail},
		{Prefix: "/.well-known/openid-configuration", Target: gw.backendWebmail},
		{Prefix: "/.well-known/jwks.json", Target: gw.backendWebmail},
		{Prefix: "/oauth2/", Target: gw.backendWebmail},
		{Prefix: "/api/v1/auth/sso/", Target: gw.backendWebmail},
		// TLS reports posted over HTTPS (RFC 8460 §3), the rua=https: target the
		// admin panel prescribes in each domain's _smtp._tls record.
		{Prefix: "/tlsrpt", Target: gw.backendMta},
		{Prefix: "/_internal/cluster/", Target: gw.backendMta},
		{Prefix: "/", Target: gw.backendWebmail},
	}
	if gw.backendAdmin != "" {
		routes = append(routes,
			gateway.Route{Prefix: "/_internal/cluster/pod/", Target: gw.backendAdmin},
			gateway.Route{Prefix: "/scim/v2/", Target: gw.backendAdmin},
			gateway.Route{Prefix: "/inbound-attachments/", Target: gw.backendAdmin},
			gateway.Route{Prefix: "/status", Target: gw.backendAdmin},
		)
	}
	h, err := gateway.Handler(routes)
	if err != nil {
		log.Fatalf("hermex-gateway: %v", err)
	}
	return withAdminHost(gw, gateway.WithClusterProxy(clusterCfg, h))
}

// withAdminHost sends every request whose Host is the configured admin host name
// to the admin panel, and every other request to next, so the panel is reachable
// only under its own name and never under a mail host. With no admin host name
// configured the panel is not on the front door at all. Only Host decides: a
// client-sent X-Forwarded-Host is not trusted at the outermost hop.
func withAdminHost(gw gatewaySettings, next http.Handler) http.Handler {
	if gw.adminHost == "" {
		return next
	}
	admin, err := gateway.Handler([]gateway.Route{{Prefix: "/", Target: gw.backendAdmin}})
	if err != nil {
		log.Fatalf("hermex-gateway: %v", err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if normalizeHost(r.Host) == gw.adminHost {
			admin.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// openCertStore opens the directory the TLS certificate store lives in.
//
// The gateway's database connection is used only for that store: it serves an
// admin-uploaded certificate, and picks up a renewal, at the front door without a
// restart, falling back to the config-file certificate when the store has none. The
// connection is opened lazily (no startup Ping): if the directory is unreachable when
// the gateway starts, it still comes up on the config-file certificate and the
// provider's poll adopts the store once it returns, the front door must not be held
// hostage to the cert store at boot.
func openCertStore(cfg *config.Config) (*sql.DB, *directory.SQLDirectory) {
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-gateway: open directory: %v", err)
	}
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-gateway: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	return db, dir
}
