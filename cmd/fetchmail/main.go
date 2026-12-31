// Command fetchmail runs the hermEX fetch-worker daemon: it periodically polls every
// configured remote POP3/IMAP account and delivers new mail into the local mailbox
// through the normal local delivery path.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/fetchmail"
	"hermex/internal/health"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mta"
	"hermex/internal/notify"
	"hermex/internal/objectstore"
	"hermex/internal/observability"
	"hermex/internal/podbridge"
	"hermex/internal/reload"
	"hermex/internal/replication"
)

// fetchInterval is how often the worker polls every active source account. A new remote
// message is delivered locally at most this long after it arrives at the source.
const fetchInterval = 5 * time.Minute

func main() {
	cfgPath := flag.String("config", "/etc/hermex/config.json", "path to the JSON config file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("hermex-fetchmail: %v", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		log.Fatalf("hermex-fetchmail: open directory: %v", err)
	}
	if err := db.Ping(); err != nil {
		log.Fatalf("hermex-fetchmail: directory unreachable: %v", err)
	}
	dir := directory.NewSQL(db)
	// At-rest wrapping for the private keys the directory stores (DKIM signing
	// keys, uploaded TLS keys). An unset secret leaves them in plaintext and says
	// so on startup.
	dir.SetKeySecret(cfg.KeyWrapSecret())
	if err := dir.EnsureSchema(); err != nil {
		log.Fatalf("hermex-fetchmail: schema: %v", err)
	}
	directory.RegisterHoldResolver(dir)
	directory.RegisterItemVersionResolver(dir)
	logger, logClose := logging.Build("hermex-fetchmail", cfg.LogDSN(), cfg.LogSpillDir)
	dir.SetLogger(logger)
	go logging.RunSpillLimit(context.Background(), "hermex-fetchmail", logger, dir.GetLogSpillLimitMB)
	objectstore.SetDefaultLogger(logger)
	mta.SetDefaultLogger(logger) // post-delivery pass failures route to the central log
	notify.EnableProducer(cfg.NotifyURL, cfg.NotifySecret, logger)

	// Per-message size cap for the fetch clients: a remote source decides how many
	// bytes it sends, so the operator's inbound limit bounds what one message may
	// cost. Read at startup and re-read every minute, so a change applies without a
	// restart; 0 keeps the client's built-in ceiling.
	applyFetchSizeLimit(dir.GetMessageSizeSettings, fetchmail.SetMaxMessage, logger)
	go runFetchSizeMaintenance(dir.GetMessageSizeSettings, fetchmail.SetMaxMessage, logger)

	// Source-address policy: whether a configured source may resolve to an internal
	// address. Off unless a system administrator turns it on, and re-read on the
	// same cadence so the change applies without a restart.
	applyFetchPolicy(dir.GetFetchSettings, fetchmail.SetAllowInternalSources, logger)
	go runFetchPolicyMaintenance(dir.GetFetchSettings, fetchmail.SetAllowInternalSources, logger)

	// Antivirus: install the package-level scanner from clamd_addr (a no-op when
	// unset), so fetched mail is scanned before it reaches a mailbox.
	mta.EnableScanning(cfg.ClamdAddr, dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableArchivePolicy(dir, cfg.QuarantinePath, cfg.Hostname, logger)
	mta.EnableTransportRules(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableCentralSignatures(dir, logger)
	mta.EnableJournaling(dir, cfg.Hostname, logger)
	mta.EnableDLP(dir, cfg.ModerationPath, cfg.Hostname, logger)
	mta.EnableSensitivity(dir, logger)
	mta.EnableAntiBEC(dir, logger)
	mta.EnableMessageTrace(dir, cfg.NodeIDValue(), "fetchmail", logger)

	deliver := func(mailbox string, raw []byte, when time.Time) error {
		return deliverFetchedMessage(dir, mailbox, raw, when)
	}

	nodeID := cfg.NodeIDValue()
	router := cluster.NewRouter(nodeID, cfg.ClusterEdgeOnly, dir, dir, logger)
	health.SetDrainStateProvider(router.LocalDrainState)
	router.SetDomainLookup(dir)
	router.SetHealthProber(cfg.InternalPodSecretBytes(), dir)
	mta.EnableClusterDelivery(router, cfg.InternalPodSecretBytes(), logger)
	bridge := podbridge.NewClient(router, cfg.InternalPodSecretBytes(), logger)
	router.SetFailoverHandler(replication.NewEngine(dir, router, bridge, cfg, nodeID, logger).TryAutoFailover)
	dir.SetClusterHooks(bridge)
	mta.EnablePodBridge(bridge)
	scopedStore := nodeFetchStore{SQLDirectory: dir, nodeID: nodeID}
	guard := buildFetchGuard(dir, nodeID, logger)

	// lifecycle.Loop, not lifecycle.Func: shutdown must wait for the fetch cycle to
	// return, because the cleanups that follow close the directory database this
	// loop delivers through.
	worker := lifecycle.Loop(func(ctx context.Context) {
		runFetch(ctx, scopedStore, deliver, fetchInterval, guard, logger)
	})

	logger.Info(logging.System, "daemon.startup", logging.Fields{"daemon": "fetchmail", "node_id": nodeID})

	reloader := reload.New(reload.Options{
		Daemon:      "fetchmail",
		ConfigPath:  *cfgPath,
		Initial:     cfg,
		Logger:      logger,
		EpochReader: dir.GetSettingsEpoch,
		OnRefresh: []func(){
			func() { applyFetchSizeLimit(dir.GetMessageSizeSettings, fetchmail.SetMaxMessage, logger) },
			func() { applyFetchPolicy(dir.GetFetchSettings, fetchmail.SetAllowInternalSources, logger) },
			func() {
				if err := router.RefreshHASettings(); err != nil {
					logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.System, Name: "cluster.ha.reload", Err: err.Error()})
				}
			},
		},
	})
	health.SetReloadInfoProvider(reloader.HealthInfo)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	obsClose := observability.StartDaemon(ctx, "fetchmail", dir, logger)
	comps := append([]lifecycle.Component{worker, lifecycle.Loop(router.RunMaintenance), lifecycle.Loop(reloader.Run)},
		health.Components(cfg.HealthAddrFor("fetchmail"), "fetchmail", health.Check{Name: "directory", Probe: db.PingContext})...)
	if err := lifecycle.Run(ctx, lifecycle.DefaultShutdownTimeout, comps, logClose, db.Close, func() error { obsClose(); return nil }); err != nil {
		log.Fatalf("hermex-fetchmail: %v", err)
	}
}

func buildFetchGuard(dir *directory.SQLDirectory, nodeID int, logger *logging.Logger) func(context.Context) (func(), bool) {
	lockName := directory.NodeLockName(directory.LockFetchmail, nodeID)
	return func(passCtx context.Context) (func(), bool) {
		rel, ok, lockErr := dir.TryLock(passCtx, lockName)
		if lockErr != nil {
			logger.Warn(logging.MTA, "fetchmail.lock.fail", logging.Fields{"err": lockErr.Error()})
			return nil, false
		}
		return rel, ok
	}
}

type nodeFetchStore struct {
	*directory.SQLDirectory
	nodeID int
}

func (n nodeFetchStore) ListActiveFetchmail() ([]directory.FetchmailEntry, error) {
	return n.ListActiveFetchmailByHomeserver(n.nodeID)
}

// runFetch polls active accounts for this node once at startup and then every interval
// until ctx is cancelled, using guard to avoid duplicate polls in active-passive pods.
func runFetch(ctx context.Context, store fetchmail.Store, deliver fetchmail.Deliverer, interval time.Duration, guard func(context.Context) (func(), bool), logger *logging.Logger) {
	pollOnceGuarded(ctx, store, deliver, guard, logger)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pollOnceGuarded(ctx, store, deliver, guard, logger)
		}
	}
}

func pollOnceGuarded(ctx context.Context, store fetchmail.Store, deliver fetchmail.Deliverer, guard func(context.Context) (func(), bool), logger *logging.Logger) {
	if guard != nil {
		release, ok := guard(ctx)
		if !ok {
			return
		}
		defer release()
	}
	pollOnce(ctx, store, deliver, logger)
}

// pollOnce runs one fetch cycle, logging each failed account and the delivered count.
func pollOnce(ctx context.Context, store fetchmail.Store, deliver fetchmail.Deliverer, logger *logging.Logger) {
	n, errs := fetchmail.Poll(ctx, store, deliver, time.Now())
	for _, e := range errs {
		logger.Emit(logging.Event{
			Level:     logging.LevelError,
			Subsystem: logging.MTA,
			Name:      "fetchmail.error",
			Fields:    logging.Fields{"err": e.Error()},
		})
	}
	if n > 0 {
		logger.Info(logging.MTA, "fetchmail.delivered", logging.Fields{"count": n})
	}
}

// applyFetchSizeLimit reads the operator's inbound message size limit and applies it
// to the fetch clients. A missing row or a read error leaves the cap unchanged, so a
// settings failure never starts refusing mail unexpectedly.
func applyFetchSizeLimit(read func() (directory.MessageSizeSettings, bool, error), setMax func(int64), logger *logging.Logger) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-fetchmail", "message-size", "leaving the fetch cap unchanged", err)
		return
	}
	if !found {
		return
	}
	setMax(s.MaxInboundBytes)
}

// runFetchSizeMaintenance re-applies the cap every minute so an admin change takes
// effect without a restart. It runs until the process exits.
func runFetchSizeMaintenance(read func() (directory.MessageSizeSettings, bool, error), setMax func(int64), logger *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyFetchSizeLimit(read, setMax, logger)
	}
}

// applyFetchPolicy reads the operator's source policy and applies it. A missing row
// keeps the built-in default (internal sources refused) and a read error leaves the
// current setting in place, so a settings failure never opens the block by accident.
func applyFetchPolicy(read func() (directory.FetchSettings, bool, error), setAllow func(bool), logger *logging.Logger) {
	s, found, err := read()
	if err != nil {
		logging.SettingsReadFailed(logger, "hermex-fetchmail", "fetch-policy", "leaving the source policy unchanged", err)
		return
	}
	if !found {
		return
	}
	setAllow(s.AllowInternalSources)
}

// runFetchPolicyMaintenance re-applies the source policy every minute so an admin
// change takes effect without a restart. It runs until the process exits.
func runFetchPolicyMaintenance(read func() (directory.FetchSettings, bool, error), setAllow func(bool), logger *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		applyFetchPolicy(read, setAllow, logger)
	}
}

func deliverFetchedMessage(dir *directory.SQLDirectory, mailbox string, raw []byte, when time.Time) error {
	if mta.ScanFetched(dir, mailbox, raw, when) {
		return nil
	}
	var handled bool
	raw, handled = mta.ApplyFetchedAntiBEC(mailbox, raw, when)
	if handled {
		return nil
	}
	raw, handled = mta.ApplyFetchedTransportRules(dir, mailbox, raw, when)
	if handled {
		return nil
	}
	unresolved, err := mta.DeliverRetrieved(dir, mailbox, raw, when)
	if err != nil {
		return err
	}
	if len(unresolved) > 0 {
		return fmt.Errorf("local recipient %q does not resolve", mailbox)
	}
	return nil
}
