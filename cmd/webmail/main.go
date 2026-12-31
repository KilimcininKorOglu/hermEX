// Command webmail runs the hermEX webmail server: it serves the single-page
// app and its /api/v1 JSON API, authenticating users against the directory
// database and serving their mailboxes from the object store.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/authlimit"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/dkimsign"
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
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/sendas"
	"hermex/internal/serve"
	"hermex/internal/smime"
	"hermex/internal/sso"
	"hermex/internal/ssrfguard"
	"hermex/internal/tlscert"
	"hermex/internal/webmailapi"
)

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, db, dir, logger, logClose := openDirectory(*cfgPath)
	objectstore.SetDefaultLogger(logger) // store infra failures route to the central log
	mta.SetDefaultLogger(logger)         // post-delivery pass failures route to the central log
	webmailapi.SetDefaultLogger(logger)  // best-effort API failures (a Sent copy that could not be filed) route there too
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)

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
	mta.EnableMessageTrace(dir, cfg.NodeIDValue(), "webmail", logger)
	mta.EnableSieve(dir, logger)
	mta.EnableSMIMELifecycle(dir, dir, []byte(cfg.WebmailSecret), logger)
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

	// The session cookie is marked Secure when the front door terminates TLS, which
	// the shared config signals via a configured certificate.
	oauthVerifier := oauth2auth.NewVerifier(dir, cfg.Hostname, logger)
	dir.SetOAuthVerifier(oauthVerifier)
	oauthSrv := oauth2auth.NewServer(dir, oauthVerifier)
	api := webmailapi.NewServer(dir, dir, spool, cfg.Hostname, []byte(cfg.WebmailSecret), cfg.WebmailDist, cfg.TLSCert != "")
	api.SetMobileConfigTLSFiles(cfg.TLSCert, cfg.TLSKey)
	api.SetUndoStore(dir)
	api.SetOAuthServer(oauthSrv, oauthVerifier)
	api.SetSSOManager(sso.NewManager(dir), dir)
	api.SetNodeID(cfg.NodeIDValue())
	api.Revocation = smime.NewRevocationChecker(ssrfguard.Client(false))
	api.SMIMECipher = newSMIMECipherReader(dir, logger)
	api.SetSMIMELifecycle(dir)
	// Failed-login lockout: read the stored tuning at startup and re-read it every
	// minute, so an operator can tighten it during a credential-stuffing wave, or
	// loosen it when legitimate users are being locked out, without a restart.
	authlimit.Apply("hermex-webmail", logger, api.Limiter(), dir.GetLoginLockoutSettings)
	go authlimit.RunMaintenance("hermex-webmail", logger, api.Limiter(), dir.GetLoginLockoutSettings)
	pub := publicfolder.New(cfg)
	pub.SetBridge(podbridge.NewPublicFolderBridge(bridge))
	api.Pub = pub         // per-domain public folders, rooted at the config's HomedirFor
	api.SetBridge(bridge) // cross-pod free/busy, certs, OpenPGP/WKD, recall, quarantine, public folders
	fed := federation.NewService(dir, dir, ews.FederationCalendarReader)
	fed.Bridge = bridge
	fed.Logger = logger
	api.SetFederation(fed)
	api.DigestSecret = []byte(cfg.DigestSecret) // verifies quarantine-digest release links (empty disables them)

	// Webmail request-body cap: read at startup and re-read every minute so an admin's
	// change applies without a restart; 0 keeps the built-in default.
	applyWebmailSizeLimit(logger, dir.GetSizeLimits, webmailapi.SetMaxRequestBody, webmailapi.SetMaxFreeBusyTargets, webmailapi.SetMaxPreviewBytes)
	go runWebmailSizeMaintenance(logger, dir.GetSizeLimits, webmailapi.SetMaxRequestBody, webmailapi.SetMaxFreeBusyTargets, webmailapi.SetMaxPreviewBytes)
	applyWebmailMigrationLimit(logger, dir.GetMigrationSettings, webmailapi.SetMaxMigrationUpload)
	go runWebmailMigrationLimitMaintenance(logger, dir.GetMigrationSettings, webmailapi.SetMaxMigrationUpload)
	addr := orDefault(cfg.WebmailAddr, ":8080")
	// Outbound abuse limiting: this daemon queues external mail through
	// DeliverAndRelay, so a compromised account must meet the same per-account
	// recipient cap SMTP submission enforces. It starts disabled and follows the
	// stored settings without a restart.
	mta.StartOutboundLimiter("hermex-webmail", logger, dir.GetOutboundSettings)
	mta.StartAutoReply("hermex-webmail", logger, dir.GetAutoReplySettings)
	// A meeting message this daemon delivers to a local mailbox gets the same
	// delivery-time processing the MTA applies.
	meeting.InstallDeliveryHooks(logger)
	// The operator's inbound message size limit applies to this daemon's sends
	// too: SMTP refuses an oversized message during DATA, and nothing here ever
	// reaches an SMTP session.
	mta.StartMessageSizeLimit("hermex-webmail", logger, dir.GetMessageSizeSettings)
	// Per-client HTTP request limiter: read the stored settings at startup and
	// re-read them every minute, so an operator's change applies without a restart.
	// It is off until an operator enables it, and any read failure leaves it as it
	// is, so a settings problem never starts throttling clients. It caps requests
	// of every kind; the failed-login throttle in internal/authlimit is separate and
	// stays in place.
	httpLimiter := httplimit.NewLimiter()
	httplimit.Apply("hermex-webmail", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	go httplimit.RunMaintenance("hermex-webmail", logger, httpLimiter, dir.GetHTTPRateLimitSettings)
	provider := startTLS(cfg, dir, logger)
	hs, err := serve.New(addr, api.Handler(), provider, logger, logging.Webmail, httpLimiter)
	if err != nil {
		log.Fatalf("hermex-webmail: %v", err)
	}

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "webmail", "addr": addr})
	log.Printf("hermex-webmail listening on %s", addr)
	reloader := reload.New(reload.Options{
		Daemon:      "webmail",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		TLS:         provider,
		OnRefresh: []func(){
			func() { authlimit.Apply("hermex-webmail", logger, api.Limiter(), dir.GetLoginLockoutSettings) },
			func() { httplimit.Apply("hermex-webmail", logger, httpLimiter, dir.GetHTTPRateLimitSettings) },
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
	runUntilSignal(cfg, db, dir, logger, provider, router, reloader, api, hs, spool.Close, logClose)
}

// orDefault returns v, or fallback when v is empty.
func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// openDirectory loads the config, opens the directory database and builds the
// logger. Every failure here is fatal: the daemon cannot serve a mailbox without the
// accounts behind it, nor sign a session without its own secret.
func openDirectory(cfgPath string) (*config.Config, *sql.DB, *directory.SQLDirectory, *logging.Logger, func() error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("hermex-webmail: %v", err)
	}
	if cfg.WebmailSecret == "" {
		log.Fatalf("hermex-webmail: webmail_secret is required")
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-webmail: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-webmail: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-webmail: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	dir.SetLDAPVerifier(ldapauth.New())
	logger, logClose := logging.Build("hermex-webmail", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-webmail", logger, dir.GetLogSpillLimitMB)
	return cfg, db, dir, logger, logClose
}

// openSpool opens the shared relay spool the MTA drains. Composed mail with external
// recipients is enqueued there, DKIM-signed with the sending domain's key as it is
// spooled.
func openSpool(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *relay.Spool {
	spool, err := relay.OpenMariaDB(cfg.RelayDSN())
	if err != nil {
		log.Fatalf("hermex-webmail: open relay spool: %v", err)
	}
	spool.Signer = &dkimsign.Signer{Keys: dir, Logger: logger}
	return spool
}

// startTLS resolves the serving certificate: the config-file cert as a fallback,
// overridden by an admin-uploaded cert the provider polls for, so a renewal applies
// without a restart.
func startTLS(cfg *config.Config, dir *directory.SQLDirectory, logger *logging.Logger) *tlscert.Provider {
	provider, err := tlscert.New(cfg, dir, logger)
	if err != nil {
		log.Fatalf("hermex-webmail: tls: %v", err)
	}
	if provider.TLSEnabled() {
		go provider.RunMaintenance()
	}
	return provider
}

// runUntilSignal starts the push poller and the session prune, then serves until a
// shutdown signal arrives, drains the server and runs the cleanups in order.
func runUntilSignal(cfg *config.Config, db *sql.DB, dir *directory.SQLDirectory, logger *logging.Logger, provider *tlscert.Provider, router *cluster.Router, reloader *reload.Coordinator, api *webmailapi.Server, hs lifecycle.Component, cleanups ...func() error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "webmail", dir, logger)
	// Web push: poll push subscribers' inboxes and notify their devices of new mail.
	api.StartPushPoller(ctx, 15*time.Second)
	go runWebmailSessionPrune(ctx, dir, logger)
	go runWebmailOAuthPrune(ctx, dir, logger)
	checks := []health.Check{{Name: "directory", Probe: db.PingContext}}
	if provider.TLSEnabled() {
		// Report the serving certificate's remaining validity, so a renewal that
		// failed shows as degraded before clients start failing handshakes.
		checks = append(checks, tlscert.ExpiryCheck(provider))
	}
	comps := append([]lifecycle.Component{hs, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run), lifecycle.Loop(api.RunCalendarSubscriptionSync), lifecycle.Loop(api.RunRSSSync), lifecycle.Loop(api.StartUndoSendWorker), lifecycle.Loop(api.StartMailMergeWorker), lifecycle.Loop(api.StartRecurringMailWorker), lifecycle.Loop(api.StartRoomKioskWorker)},
		health.Components(cfg.HealthAddrFor("webmail"), "webmail", checks...)...)
	cleanups = append([]func() error{api.FlushPendingUndo}, cleanups...)
	cleanups = append(cleanups, db.Close, func() error { obsClose(); return nil })
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, cleanups...); err != nil {
		log.Fatalf("hermex-webmail: %v", err)
	}
}

// applyWebmailSizeLimit reads the stored webmail request-body cap and applies it. A
// missing row or a read error leaves the cap unchanged, so a settings failure never
// shrinks it unexpectedly.
func applyWebmailSizeLimit(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), setRequestBody, setFreeBusyTargets, setPreviewBytes func(int64)) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-webmail", "size-limits", "leaving the request cap unchanged", err)
		return
	}
	if !found {
		return
	}
	setRequestBody(s.WebmailRequestBytes)
	setFreeBusyTargets(s.FreeBusyMaxTargets)
	setPreviewBytes(s.WebmailPreviewMaxBytes)
}

// runWebmailSizeMaintenance re-applies the webmail request-body cap every minute so an
// admin change takes effect without a restart. It runs until the process exits.
func runWebmailSizeMaintenance(logger *logging.Logger, read func() (directory.SizeLimits, bool, error), setRequestBody, setFreeBusyTargets, setPreviewBytes func(int64)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyWebmailSizeLimit(logger, read, setRequestBody, setFreeBusyTargets, setPreviewBytes)
	}
}

func applyWebmailMigrationLimit(logger *logging.Logger, read func() (directory.MigrationSettings, bool, error), setMaxUpload func(int64)) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-webmail", "migration-settings", "leaving the migration upload cap unchanged", err)
		return
	}
	if !found {
		return
	}
	setMaxUpload(s.MaxUploadBytes)
}

func runWebmailMigrationLimitMaintenance(logger *logging.Logger, read func() (directory.MigrationSettings, bool, error), setMaxUpload func(int64)) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyWebmailMigrationLimit(logger, read, setMaxUpload)
	}
}

// runWebmailSessionPrune deletes expired webmail session rows once a minute. Every
// read already filters on expiry, so an expired row is inert, but nothing removed it:
// each login that ended by the browser closing rather than by an explicit logout left
// a row behind forever. Guarded so several instances do not scan the same table at
// once; a refusal or a lock error simply skips this pass.
func runWebmailSessionPrune(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	sweep := func() {
		release, ok, err := dir.TryLock(ctx, directory.LockWebmailSessionPrune)
		if err != nil {
			logger.Info(logging.Webmail, "session.prune.lock.fail", logging.Fields{"error": err.Error()})
			return
		}
		if !ok {
			return
		}
		defer release()
		if _, err := dir.PurgeExpiredWebmailSessions(time.Now().Unix()); err != nil {
			logger.Info(logging.Webmail, "session.prune.fail", logging.Fields{"error": err.Error()})
		}
	}
	sweep()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}

func runWebmailOAuthPrune(ctx context.Context, dir *directory.SQLDirectory, logger *logging.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := dir.PruneExpiredOAuth(time.Now().Unix()); err != nil {
				logger.Info(logging.Webmail, "oauth.prune.fail", logging.Fields{"error": err.Error()})
			}
			if _, err := dir.PruneExpiredSSOData(time.Now().Unix()); err != nil {
				logger.Info(logging.Webmail, "sso.prune.fail", logging.Fields{"error": err.Error()})
			}
		}
	}
}

func newSMIMECipherReader(dir *directory.SQLDirectory, logger *logging.Logger) func() string {
	var cur atomic.Pointer[string]
	refresh := func() {
		st, found, err := dir.GetTLSSettings()
		if err != nil {
			logging.SettingsReadFailed(logger, "hermex-webmail", "tls_settings", "keeping previous S/MIME cipher", err)
			return
		}
		if found && st.SMIMECipher != "" {
			v := st.SMIMECipher
			cur.Store(&v)
		}
	}
	refresh()
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for range tick.C {
			refresh()
		}
	}()
	return func() string {
		if p := cur.Load(); p != nil {
			return *p
		}
		return smime.CipherAES256GCM
	}
}
