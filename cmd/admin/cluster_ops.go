package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hermex/internal/activesync"
	"hermex/internal/admin"
	"hermex/internal/antispam"
	"hermex/internal/atomicfile"
	"hermex/internal/cluster"
	"hermex/internal/config"
	"hermex/internal/directory"
	"hermex/internal/ews"
	"hermex/internal/httplimit"
	"hermex/internal/lifecycle"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/migrateops"
	"hermex/internal/mta"
	"hermex/internal/objectstore"
	"hermex/internal/podbridge"
	"hermex/internal/publicfolder"
	"hermex/internal/relay"
	"hermex/internal/reload"
	"hermex/internal/replication"
	"hermex/internal/sendas"
	"hermex/internal/serve"
	"hermex/internal/tlscert"
)

type podDeviceAdapter struct{}

func (podDeviceAdapter) List(st *objectstore.Store) ([]podbridge.DeviceInfo, error) {
	devs, err := activesync.Devices(st)
	if err != nil {
		return nil, err
	}
	out := make([]podbridge.DeviceInfo, len(devs))
	for i, d := range devs {
		out[i] = podbridge.DeviceInfo{
			DeviceID: d.DeviceID, DeviceUser: d.DeviceUser, DeviceType: d.DeviceType,
			UserAgent: d.UserAgent, ASVersion: d.ASVersion, Model: d.Model, IMEI: d.IMEI,
			FriendlyName: d.FriendlyName, OS: d.OS, OSLanguage: d.OSLanguage,
			PhoneNumber: d.PhoneNumber, EnableOutboundSMS: d.EnableOutboundSMS,
			MobileOperator: d.MobileOperator, HasRecoveryPassword: d.HasRecoveryPassword,
			FirstSync: d.FirstSync, LastSync: d.LastSync, FoldersSynced: d.FoldersSynced, WipeStatus: d.WipeStatus,
			AckedPolicyKey: d.AckedPolicyKey, PolicyStatus: d.PolicyStatus, PolicyUpdatedAt: d.PolicyUpdatedAt,
		}
	}
	return out, nil
}

func (podDeviceAdapter) Resync(st *objectstore.Store, id string) error {
	return activesync.ResyncDevice(st, id)
}

func (podDeviceAdapter) Delete(st *objectstore.Store, id string) error {
	return activesync.DeleteDevice(st, id)
}

func (podDeviceAdapter) RequestWipe(st *objectstore.Store, id string, accOnly bool) error {
	return activesync.RequestWipe(st, id, accOnly)
}

func (podDeviceAdapter) CancelWipe(st *objectstore.Store, id string) error {
	return activesync.CancelWipe(st, id)
}

func adminPodFreeBusy(st *objectstore.Store, start, end time.Time, detailed bool) ([]podbridge.FreeBusyEvent, error) {
	evs, err := ews.CalendarFreeBusy(st, start, end, detailed)
	if err != nil {
		return nil, err
	}
	out := make([]podbridge.FreeBusyEvent, 0, len(evs))
	for _, ev := range evs {
		pe := podbridge.FreeBusyEvent{
			StartTime: ev.StartTime,
			EndTime:   ev.EndTime,
			BusyType:  ev.BusyType,
			Status:    ev.Status,
		}
		if ev.Details != nil {
			pe.Details = &podbridge.FreeBusyDetails{
				Subject: ev.Details.Subject, Location: ev.Details.Location,
				IsMeeting: ev.Details.IsMeeting, IsRecurring: ev.Details.IsRecurring,
				IsException: ev.Details.IsException, IsReminderSet: ev.Details.IsReminderSet,
				IsPrivate: ev.Details.IsPrivate,
			}
		}
		out = append(out, pe)
	}
	return out, nil
}

func adminPodModerationDeliver(dir *directory.SQLDirectory) podbridge.ModerationDeliverFunc {
	return func(from, rcptAddr string, raw []byte) error {
		unresolved, err := mta.Deliver(dir, from, []string{rcptAddr}, raw, time.Now())
		if err != nil {
			return err
		}
		if len(unresolved) > 0 {
			return fmt.Errorf("unresolved moderation recipient %s", unresolved[0])
		}
		return nil
	}
}

func initClusterContext(c *cmdContext, logger *logging.Logger) {
	if c == nil || c.dir == nil || c.cfg == nil {
		return
	}
	c.router = cluster.NewRouter(c.cfg.NodeIDValue(), c.cfg.ClusterEdgeOnly, c.dir, c.dir, logger)
	c.router.SetDomainLookup(c.dir)
	c.router.SetHealthProber(c.cfg.InternalPodSecretBytes(), c.dir)
	c.bridge = podbridge.NewClient(c.router, c.cfg.InternalPodSecretBytes(), logger)
	c.repl = replication.NewEngine(c.dir, c.router, c.bridge, c.cfg, c.cfg.NodeIDValue(), logger)
	c.router.SetFailoverHandler(c.repl.TryAutoFailover)
	c.dir.SetClusterHooks(c.bridge)
	sendas.EnableClusterBridge(c.bridge)
	mta.EnablePodBridge(c.bridge)
}

func buildPodHandler(dir *directory.SQLDirectory, cfg *config.Config, router *cluster.Router, logger *logging.Logger, reloader *reload.Coordinator) http.Handler {
	pub := publicfolder.New(cfg)
	bridge := podbridge.NewClient(router, cfg.InternalPodSecretBytes(), logger)
	repl := replication.NewEngine(dir, router, bridge, cfg, cfg.NodeIDValue(), logger)
	var reloadHook podbridge.ReloadConfigFunc
	if reloader != nil {
		reloadHook = func(_ context.Context, reason string) (podbridge.ReloadResp, error) {
			snap := reloader.ReloadConfig(reason)
			return podbridge.ReloadResp{
				NodeID:             cfg.NodeIDValue(),
				Epoch:              snap.Epoch,
				LogLevel:           snap.LogLevel,
				ReadReplicaEnabled: snap.ReadReplicaEnabled,
				ChangedSafe:        snap.ChangedSafe,
				RestartRequired:    snap.RestartRequired,
				LastReloadAt:       snap.LastReloadAt,
				LastError:          snap.LastError,
			}, nil
		}
	}
	return podbridge.NewHandler(podbridge.HandlerConfig{
		Accounts:          dir,
		Dir:               dir,
		Router:            router,
		Paths:             cfg,
		Pub:               pub,
		Secret:            cfg.InternalPodSecretBytes(),
		Logger:            logger,
		NodeID:            cfg.NodeIDValue(),
		Devices:           podDeviceAdapter{},
		FreeBusy:          adminPodFreeBusy,
		ModerationDeliver: adminPodModerationDeliver(dir),
		HealthProbe:       adminPodHealthProbe(dir, cfg),
		ReloadConfig:      reloadHook,
		MetricsScrape:     adminPodMetricsScrape(dir, cfg),
		DrainStatus:       adminPodDrainStatus(cfg),
		DrainFlush:        adminPodDrainFlush(cfg),
		DAGSyncHook:       repl.SyncLocalStoreHook,
		ExtraRoots:        cfg.DataPartitions,
		DataDir:           cfg.DataDir,
		ClamdAddr:         cfg.ClamdAddr,
	})
}

func adminPodDrainStatus(cfg *config.Config) podbridge.DrainStatusFunc {
	return func(context.Context) (total, pending, deferred int, err error) {
		dsn := strings.TrimSpace(cfg.RelayDSN())
		if dsn == "" {
			return 0, 0, 0, nil
		}
		sp, oErr := relay.OpenMariaDB(dsn)
		if oErr != nil {
			return 0, 0, 0, oErr
		}
		defer func() {
			if cErr := sp.Close(); cErr != nil && err == nil {
				err = cErr
			}
		}()
		sum, sErr := sp.QueueStats()
		if sErr != nil {
			return 0, 0, 0, sErr
		}
		return sum.Total, sum.Pending + sum.Interrupted, sum.Deferred + sum.Held, nil
	}
}

func adminPodDrainFlush(cfg *config.Config) podbridge.DrainFlushFunc {
	return func(context.Context) (flushed int, err error) {
		dsn := strings.TrimSpace(cfg.RelayDSN())
		if dsn == "" {
			return 0, nil
		}
		sp, oErr := relay.OpenMariaDB(dsn)
		if oErr != nil {
			return 0, oErr
		}
		defer func() {
			if cErr := sp.Close(); cErr != nil && err == nil {
				err = cErr
			}
		}()
		entries, lErr := sp.List()
		if lErr != nil {
			return 0, lErr
		}
		now := time.Now()
		for i := range entries {
			if rErr := sp.RetryNow(entries[i].RecipientID, now); rErr != nil {
				return flushed, rErr
			}
			flushed++
		}
		return flushed, nil
	}
}

func runAutoRebalanceLoop(
	ctx context.Context,
	dir *directory.SQLDirectory,
	router *cluster.Router,
	logger *logging.Logger,
	wakeFn func(),
) {
	if dir == nil || router == nil {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			runAutoRebalanceTick(ctx, dir, router, logger, wakeFn)
		}
	}
}

func runAutoRebalanceTick(
	ctx context.Context,
	dir *directory.SQLDirectory,
	router *cluster.Router,
	logger *logging.Logger,
	wakeFn func(),
) {
	cfg, err := dir.GetClusterHASettings()
	if err != nil || !cfg.AutoRebalanceEnabled {
		return
	}
	now := time.Now().Unix()
	if cfg.LastRebalanceAt > 0 && now-cfg.LastRebalanceAt < int64(cfg.RebalanceCooldownSeconds) {
		return
	}
	unlock, locked, lErr := dir.TryLock(ctx, directory.LockClusterRebalance)
	if lErr != nil || !locked {
		return
	}
	defer unlock()
	queued := queueDueRebalanceJobs(dir, router, cfg, logger)
	if queued > 0 && wakeFn != nil {
		wakeFn()
	}
}

func queueDueRebalanceJobs(
	dir *directory.SQLDirectory,
	router *cluster.Router,
	cfg directory.ClusterHASettings,
	logger *logging.Logger,
) int {
	servers, err := dir.ListServers()
	if err != nil {
		return 0
	}
	assigns, err := dir.ListNodeMailboxAssignments()
	if err != nil {
		return 0
	}
	healthMap := routerHealthSnapshotMap(router)
	plan := cluster.ComputeRebalancePlan(servers, assigns, healthMap, cfg.RebalanceThresholdPct)
	if !plan.NeedsRebalance || len(plan.Moves) == 0 {
		return 0
	}
	limit := cfg.RebalanceMaxConcurrent
	if limit <= 0 {
		limit = 2
	}
	queued := queueAutoMovesFromPlan(dir, plan.Moves, limit, logger)
	if queued > 0 {
		if rErr := dir.RecordLastRebalanceAt(time.Now().Unix()); rErr != nil && logger != nil {
			logger.Warn(logging.Admin, "cluster.rebalance.stamp", logging.Fields{"err": rErr.Error()})
		}
	}
	return queued
}

func routerHealthSnapshotMap(router *cluster.Router) map[int]cluster.NodeHealthSnapshot {
	snaps := router.NodeHealthSnapshots()
	out := make(map[int]cluster.NodeHealthSnapshot, len(snaps))
	for i := range snaps {
		out[snaps[i].NodeID] = snaps[i]
	}
	return out
}

func queueAutoMovesFromPlan(
	dir *directory.SQLDirectory,
	moves []cluster.RebalanceMove,
	limit int,
	logger *logging.Logger,
) int {
	queued := 0
	for i := range moves {
		if queued >= limit {
			break
		}
		mv := moves[i]
		active, aErr := dir.HasActivePodMove(mv.Email)
		if aErr != nil || active {
			continue
		}
		u, found, uErr := dir.GetUser(mv.Email)
		if uErr != nil || !found {
			continue
		}
		opts, mErr := json.Marshal(migrateops.PodMoveOptions{
			SourceNode: mv.SourceNode,
			TargetNode: mv.TargetNode,
			KeepSource: false,
		})
		if mErr != nil {
			continue
		}
		if _, cErr := dir.CreateMigrationJob(directory.MigrationJob{
			Kind:        directory.MigrationKindPodMove,
			DomainID:    u.DomainID,
			TargetEmail: u.Username,
			SourceHost:  fmt.Sprintf("node-%d -> node-%d", mv.SourceNode, mv.TargetNode),
			OptionsJSON: string(opts),
			CreatedBy:   "auto-rebalance",
		}); cErr != nil {
			if logger != nil {
				logger.Warn(logging.Admin, "cluster.rebalance.queue", logging.Fields{"user": u.Username, "err": cErr.Error()})
			}
			continue
		}
		queued++
	}
	return queued
}

func adminPodHealthProbe(dir *directory.SQLDirectory, cfg *config.Config) podbridge.HealthProbeFunc {
	return func(ctx context.Context) ([]podbridge.HealthProbeItem, error) {
		targets, err := resolveStatusTargets(dir, cfg)
		if err != nil {
			return nil, err
		}
		client := &http.Client{Timeout: 3 * time.Second}
		out := make([]podbridge.HealthProbeItem, len(targets))
		var wg sync.WaitGroup
		for i := range targets {
			wg.Add(1)
			go func(idx int, t directory.HealthTarget) {
				defer wg.Done()
				out[idx] = probeTargetDetailed(ctx, client, t)
			}(i, targets[i])
		}
		wg.Wait()
		return out, nil
	}
}

func adminPodMetricsScrape(dir *directory.SQLDirectory, cfg *config.Config) podbridge.MetricsScrapeFunc {
	return func(ctx context.Context) ([]podbridge.NamedMetricStream, error) {
		targets, err := resolveStatusTargets(dir, cfg)
		if err != nil {
			return nil, err
		}
		client := &http.Client{Timeout: 3 * time.Second}
		out := make([]podbridge.NamedMetricStream, len(targets))
		var wg sync.WaitGroup
		for i := range targets {
			wg.Add(1)
			go func(idx int, t directory.HealthTarget) {
				defer wg.Done()
				out[idx] = scrapeOneHealthTarget(ctx, client, t)
			}(i, targets[i])
		}
		wg.Wait()
		var streams []podbridge.NamedMetricStream
		for _, item := range out {
			if item.Body != "" {
				streams = append(streams, item)
			}
		}
		return streams, nil
	}
}

func scrapeOneHealthTarget(ctx context.Context, client *http.Client, t directory.HealthTarget) podbridge.NamedMetricStream {
	metricsURL := strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(t.URL), "/healthz"), "/") + "/metrics"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL, nil)
	if err != nil {
		return podbridge.NamedMetricStream{}
	}
	resp, err := client.Do(req)
	if err != nil {
		return podbridge.NamedMetricStream{}
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	cerr := resp.Body.Close()
	if rerr != nil || cerr != nil || resp.StatusCode != http.StatusOK {
		return podbridge.NamedMetricStream{}
	}
	return podbridge.NamedMetricStream{Service: t.Name, Body: string(raw)}
}

func optionalInternalPodComponent(
	cfg *config.Config,
	handler http.Handler,
	provider *tlscert.Provider,
	logger *logging.Logger,
	limiter *httplimit.Limiter,
) (lifecycle.Component, error) {
	addr := strings.TrimSpace(cfg.InternalPodAddr)
	if addr == "" || handler == nil {
		return nil, nil
	}
	return serve.New(addr, handler, provider, logger, logging.Admin, limiter)
}

func (c *cmdContext) maint() clusterMaint {
	return clusterMaint{dir: c.dir, cfg: c.cfg, router: c.router, bridge: c.bridge}
}

func (c *cmdContext) mailboxStore() admin.MailboxStore {
	return admin.NewClusterMailboxStore(admin.NewMailboxStore(), c.bridge, c.dir)
}

func (c *cmdContext) publicFolder() *publicfolder.Service {
	pub := publicfolder.New(c.cfg)
	if c.bridge != nil {
		pub.SetBridge(podbridge.NewPublicFolderBridge(c.bridge))
	}
	return pub
}

type clusterMaint struct {
	dir    *directory.SQLDirectory
	cfg    *config.Config
	router *cluster.Router
	bridge *podbridge.Client
}

type remoteMailTarget struct {
	nodeID  int
	maildir string
}

func (m clusterMaint) remoteServers() []directory.Server {
	if m.router == nil || m.bridge == nil {
		return nil
	}
	var out []directory.Server
	for _, srv := range m.router.EnabledServers() {
		if !m.bridge.IsLocalNode(srv.ID) {
			out = append(out, srv)
		}
	}
	return out
}

func (m clusterMaint) remoteUserNode(email string) (int, bool) {
	if m.bridge == nil {
		return 0, false
	}
	return m.bridge.ResolveUserRemote(email)
}

func (m clusterMaint) resolveUserTargets(email string) (local []string, remote []remoteMailTarget, err error) {
	maildir, ok := m.dir.Resolve(email)
	if !ok {
		return nil, nil, fmt.Errorf("unknown or unreceivable mailbox: %s", email)
	}
	if nodeID, isRemote := m.remoteUserNode(email); isRemote {
		return nil, []remoteMailTarget{{nodeID: nodeID, maildir: maildir}}, nil
	}
	return []string{maildir}, nil, nil
}

func (m clusterMaint) resolveTargets(target string) (local []string, remote []remoteMailTarget, err error) {
	if target != "all" {
		return m.resolveUserTargets(target)
	}
	remotes := m.remoteServers()
	if len(remotes) == 0 {
		local, err = m.dir.AllMaildirs()
		return local, nil, err
	}
	local, err = m.dir.MaildirsByHomeserver(m.cfg.NodeIDValue())
	if err != nil {
		return nil, nil, err
	}
	for _, srv := range remotes {
		remote = append(remote, remoteMailTarget{nodeID: srv.ID})
	}
	return local, remote, nil
}

func (m clusterMaint) provisionMailboxes(ctx context.Context) (created, skipped []string, totalCreated, totalSkipped int, err error) {
	remotes := m.remoteServers()
	if len(remotes) == 0 {
		created, skipped, err = m.dir.ProvisionMissingMailboxes(m.cfg.MailboxRoots())
		return created, skipped, len(created), len(skipped), err
	}
	created, skipped, err = m.provisionLocalMailboxes()
	totalCreated, totalSkipped = len(created), len(skipped)
	if err != nil {
		return created, skipped, totalCreated, totalSkipped, err
	}
	for _, srv := range remotes {
		resp, rErr := m.bridge.AdminOps(ctx, srv.ID, podbridge.AdminOpsReq{Op: "provision_all"})
		if rErr != nil {
			return created, skipped, totalCreated, totalSkipped, fmt.Errorf("node %d: %w", srv.ID, rErr)
		}
		totalCreated += resp.Provisioned
		totalSkipped += resp.Skipped
	}
	return created, skipped, totalCreated, totalSkipped, nil
}

func (m clusterMaint) provisionLocalMailboxes() (created, skipped []string, err error) {
	dirs, err := m.dir.MaildirsByHomeserver(m.cfg.NodeIDValue())
	if err != nil {
		return nil, nil, err
	}
	for _, md := range dirs {
		if _, statErr := os.Stat(filepath.Join(md, "objects.sqlite3")); statErr == nil {
			continue
		}
		if err := os.MkdirAll(md, 0o700); err != nil {
			skipped = append(skipped, md)
			continue
		}
		st, oErr := objectstore.Open(md)
		if oErr != nil {
			return created, skipped, oErr
		}
		if cErr := st.Close(); cErr != nil {
			return created, skipped, cErr
		}
		created = append(created, md)
	}
	return created, skipped, nil
}

func (m clusterMaint) sweepContent(ctx context.Context, email string) (int, error) {
	md, ok := m.dir.Resolve(email)
	if !ok {
		return 0, fmt.Errorf("unknown mailbox %s", email)
	}
	if nodeID, isRemote := m.remoteUserNode(email); isRemote {
		resp, err := m.bridge.AdminOps(ctx, nodeID, podbridge.AdminOpsReq{
			Op: "sweep", Email: email, Maildir: md,
		})
		if err != nil {
			return 0, err
		}
		return resp.Removed, nil
	}
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return 0, err
	}
	defer closeLogged("mailbox "+md, st)
	return st.SweepOrphanContent()
}

func (m clusterMaint) pruneEML(ctx context.Context, target string, days int, onWarn func(string, error)) (files, boxes, opened int, reclaimed int64, first string, err error) {
	if days <= 0 {
		days = 30
	}
	local, remote, err := m.resolveTargets(target)
	if err != nil {
		return 0, 0, 0, 0, "", err
	}
	first = firstTargetMaildir(local, remote)
	cutoff := time.Now().AddDate(0, 0, -days)
	files, boxes, opened, reclaimed = pruneLocalDirs(local, cutoff, onWarn)
	for _, rt := range remote {
		resp, rErr := m.bridge.AdminOps(ctx, rt.nodeID, podbridge.AdminOpsReq{
			Op: "prune_eml", Maildir: rt.maildir, AgeDays: days,
		})
		if rErr != nil {
			return files, boxes, opened, reclaimed, first, rErr
		}
		files += resp.Removed
		reclaimed += resp.Reclaimed
		boxes += resp.Updated
		opened += resp.Checked
	}
	return files, boxes, opened, reclaimed, first, nil
}

func firstTargetMaildir(local []string, remote []remoteMailTarget) string {
	if len(local) > 0 {
		return local[0]
	}
	if len(remote) > 0 {
		return remote[0].maildir
	}
	return ""
}

func pruneLocalDirs(dirs []string, cutoff time.Time, onWarn func(string, error)) (files, boxes, opened int, reclaimed int64) {
	for _, md := range dirs {
		st, oErr := objectstore.OpenExisting(md)
		if oErr != nil {
			if onWarn != nil {
				onWarn(md, oErr)
			}
			continue
		}
		opened++
		n, sz, pErr := st.PruneEMLCache(cutoff)
		closeLogged("mailbox "+md, st)
		if pErr != nil && onWarn != nil {
			onWarn(md, pErr)
		}
		files += n
		reclaimed += sz
		if n > 0 {
			boxes++
		}
	}
	return files, boxes, opened, reclaimed
}

func (m clusterMaint) backfillPreviews(ctx context.Context, target string, onWarn func(string, error)) (rows, boxes, opened int, first string, err error) {
	local, remote, err := m.resolveTargets(target)
	if err != nil {
		return 0, 0, 0, "", err
	}
	first = firstTargetMaildir(local, remote)
	rows, boxes, opened = backfillLocalDirs(local, onWarn)
	for _, rt := range remote {
		resp, rErr := m.bridge.AdminOps(ctx, rt.nodeID, podbridge.AdminOpsReq{
			Op: "backfill", Maildir: rt.maildir,
		})
		if rErr != nil {
			return rows, boxes, opened, first, rErr
		}
		rows += resp.Updated
		opened += resp.Checked
		if resp.Updated > 0 {
			boxes += resp.Checked
		}
	}
	return rows, boxes, opened, first, nil
}

func backfillLocalDirs(dirs []string, onWarn func(string, error)) (rows, boxes, opened int) {
	for _, md := range dirs {
		st, oErr := objectstore.OpenExisting(md)
		if oErr != nil {
			if onWarn != nil {
				onWarn(md, oErr)
			}
			continue
		}
		opened++
		n, bErr := st.BackfillPreviews()
		closeLogged("mailbox "+md, st)
		if bErr != nil && onWarn != nil {
			onWarn(md, bErr)
		}
		rows += n
		if n > 0 {
			boxes++
		}
	}
	return rows, boxes, opened
}

func (m clusterMaint) backfillSearch(ctx context.Context, target string, rebuild bool, onWarn func(string, error)) (rows, boxes, opened int, first string, err error) {
	local, remote, err := m.resolveTargets(target)
	if err != nil {
		return 0, 0, 0, "", err
	}
	first = firstTargetMaildir(local, remote)
	rows, boxes, opened = backfillSearchLocalDirs(ctx, local, rebuild, onWarn)
	for _, rt := range remote {
		resp, rErr := m.bridge.AdminOps(ctx, rt.nodeID, podbridge.AdminOpsReq{
			Op: "backfill_search", Maildir: rt.maildir, Rebuild: rebuild,
		})
		if rErr != nil {
			return rows, boxes, opened, first, rErr
		}
		rows += resp.Updated
		opened += resp.Checked
		if resp.Updated > 0 {
			boxes += resp.Checked
		}
	}
	return rows, boxes, opened, first, nil
}

func backfillSearchLocalDirs(ctx context.Context, dirs []string, rebuild bool, onWarn func(string, error)) (rows, boxes, opened int) {
	for _, md := range dirs {
		n, didOpen, bErr := backfillSearchOneLocal(ctx, md, rebuild)
		if !didOpen {
			if bErr != nil && onWarn != nil {
				onWarn(md, bErr)
			}
			continue
		}
		opened++
		if bErr != nil && onWarn != nil {
			onWarn(md, bErr)
		}
		rows += n
		if n > 0 {
			boxes++
		}
	}
	return rows, boxes, opened
}

func backfillSearchOneLocal(ctx context.Context, md string, rebuild bool) (int, bool, error) {
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return 0, false, err
	}
	defer closeLogged("mailbox "+md, st)
	if rebuild {
		n, rErr := st.RebuildSearchIndex(ctx)
		return n, true, rErr
	}
	n, bErr := st.BackfillSearchIndex(ctx)
	return n, true, bErr
}

func (m clusterMaint) checkMailboxes(
	ctx context.Context,
	target string,
	repair, recoverDBs bool,
	reportLine func(string),
) (checked, withFindings int, first string, err error) {
	local, remote, err := m.resolveTargets(target)
	if err != nil {
		return 0, 0, "", err
	}
	if recoverDBs && len(remote) > 0 {
		return 0, 0, "", errors.New("--recover is not supported remotely; run on the hosting pod")
	}
	first = firstTargetMaildir(local, remote)
	for _, md := range local {
		findings, ok := checkOneMailbox(md, repair, recoverDBs)
		if !ok {
			continue
		}
		checked++
		if len(findings) > 0 {
			withFindings++
		}
	}
	rc, ri, rErr := m.checkRemoteTargets(ctx, remote, repair, reportLine)
	return checked + rc, withFindings + ri, first, rErr
}

func (m clusterMaint) checkRemoteTargets(ctx context.Context, remote []remoteMailTarget, repair bool, reportLine func(string)) (checked, issues int, err error) {
	for _, rt := range remote {
		resp, rErr := m.bridge.AdminOps(ctx, rt.nodeID, podbridge.AdminOpsReq{
			Op: "check", Maildir: rt.maildir, Repair: repair,
		})
		if rErr != nil {
			return checked, issues, rErr
		}
		for _, res := range resp.Results {
			emitRemoteCheckLine(res, reportLine)
		}
		checked += resp.Checked
		issues += resp.Issues
	}
	return checked, issues, nil
}

func emitRemoteCheckLine(res podbridge.CheckMailboxResult, reportLine func(string)) {
	if reportLine == nil {
		return
	}
	if res.Error != "" {
		reportLine(fmt.Sprintf("%s: error %s", res.Maildir, res.Error))
		return
	}
	if len(res.Findings) == 0 {
		reportLine(fmt.Sprintf("%s: ok", res.Maildir))
		return
	}
	for _, f := range res.Findings {
		reportLine(fmt.Sprintf("%s: %s", res.Maildir, f))
	}
}

func (m clusterMaint) moveMail(ctx context.Context, email string, src, dst int64, uids []uint32, copyOnly bool) (int, error) {
	md, ok := m.dir.Resolve(email)
	if !ok {
		return 0, fmt.Errorf("unknown mailbox %s", email)
	}
	if nodeID, isRemote := m.remoteUserNode(email); isRemote {
		resp, err := m.bridge.AdminOps(ctx, nodeID, podbridge.AdminOpsReq{
			Op: "move_mail", Email: email, Maildir: md,
			SrcFolder: src, DstFolder: dst, UIDs: uids, CopyOnly: copyOnly,
		})
		if err != nil {
			return 0, err
		}
		return resp.Moved, nil
	}
	st, err := objectstore.OpenExisting(md)
	if err != nil {
		return 0, err
	}
	defer closeLogged("mailbox "+md, st)
	return relocateAll(st, src, dst, uids, copyOnly), nil
}

func (m clusterMaint) backupMail(ctx context.Context, target, dest string) (done, total, opened int, firstSrc string, sharedOK bool, err error) {
	if target != "all" {
		return m.backupSingleUser(ctx, target, dest)
	}
	remotes := m.remoteServers()
	if len(remotes) == 0 {
		sources := backupSources(m.dir, m.cfg, target)
		done, opened = copyStores(sources, dest)
		sharedOK = backupSharedArtifacts(m.cfg, dest)
		if len(sources) > 0 {
			firstSrc = sources[0].dir
		}
		return done, len(sources), opened, firstSrc, sharedOK, nil
	}
	sources, allDomNames, sErr := m.localBackupSources()
	if sErr != nil {
		return 0, 0, 0, "", false, sErr
	}
	done, opened = copyStores(sources, dest)
	sharedOK = backupSharedArtifacts(m.cfg, dest)
	if len(sources) > 0 {
		firstSrc = sources[0].dir
	}
	total = len(sources)
	for _, srv := range remotes {
		total++
		outPath := filepath.Join(dest, fmt.Sprintf("pod-%d.tar.gz", srv.ID))
		req := podbridge.BackupStreamReq{NodeID: srv.ID, IncludePublic: true, Domains: allDomNames}
		if bErr := m.streamRemoteBackupFile(ctx, srv.ID, req, outPath); bErr != nil {
			return done, total, opened, firstSrc, sharedOK, bErr
		}
		opened++
		done++
	}
	return done, total, opened, firstSrc, sharedOK, nil
}

func (m clusterMaint) backupSingleUser(ctx context.Context, email, dest string) (done, total, opened int, firstSrc string, sharedOK bool, err error) {
	md, ok := m.dir.Resolve(email)
	if !ok {
		return 0, 0, 0, "", true, fmt.Errorf("unknown or unreceivable mailbox: %s", email)
	}
	if nodeID, isRemote := m.remoteUserNode(email); isRemote {
		outPath := filepath.Join(dest, fmt.Sprintf("pod-%d.tar.gz", nodeID))
		req := podbridge.BackupStreamReq{NodeID: nodeID, TargetMaildir: md}
		if bErr := m.streamRemoteBackupFile(ctx, nodeID, req, outPath); bErr != nil {
			return 0, 1, 0, md, true, bErr
		}
		return 1, 1, 1, md, true, nil
	}
	sources := []backupSource{{md, backupRel(m.cfg, md)}}
	done, opened = copyStores(sources, dest)
	return done, 1, opened, md, true, nil
}

func (m clusterMaint) localBackupSources() ([]backupSource, []string, error) {
	maildirs, err := m.dir.MaildirsByHomeserver(m.cfg.NodeIDValue())
	if err != nil {
		return nil, nil, err
	}
	domains, err := m.dir.ListDomains()
	if err != nil {
		return nil, nil, err
	}
	sources := make([]backupSource, 0, len(maildirs))
	for _, md := range maildirs {
		sources = append(sources, backupSource{md, backupRel(m.cfg, md)})
	}
	domNames := make([]string, 0, len(domains))
	localNode := m.cfg.NodeIDValue()
	for _, d := range domains {
		domNames = append(domNames, d.Name)
		if d.Homeserver != localNode {
			continue
		}
		home := m.cfg.HomedirFor(d.Name)
		if _, statErr := os.Stat(filepath.Join(home, "objects.sqlite3")); statErr == nil {
			sources = append(sources, backupSource{home, backupRel(m.cfg, home)})
		}
	}
	return sources, domNames, nil
}

func (m clusterMaint) streamRemoteBackupFile(ctx context.Context, nodeID int, req podbridge.BackupStreamReq, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	return atomicfile.WriteFunc(outPath, 0o600, func(w io.Writer) error {
		return m.bridge.StreamBackupArchive(ctx, nodeID, req, w)
	})
}

func (m clusterMaint) retrainBayes(ctx context.Context) (nbox, nspam, nham int, err error) {
	model, nbox, nspam, nham, err := m.trainLocalBayesModel()
	if err != nil {
		return nbox, nspam, nham, err
	}
	rb, rs, rh, err := m.mergeRemoteBayesModel(ctx, model)
	if err != nil {
		return nbox + rb, nspam + rs, nham + rh, err
	}
	nbox, nspam, nham = nbox+rb, nspam+rs, nham+rh
	var buf bytes.Buffer
	if sErr := model.Save(&buf); sErr != nil {
		return nbox, nspam, nham, sErr
	}
	if _, aErr := m.dir.SaveAntispamArtifact(directory.AntispamArtifactBayesModel, buf.Bytes(), time.Now().Unix()); aErr != nil {
		return nbox, nspam, nham, aErr
	}
	return nbox, nspam, nham, nil
}

func (m clusterMaint) trainLocalBayesModel() (model *antispam.BayesModel, nbox, nspam, nham int, err error) {
	dirs, err := m.dir.MaildirsByHomeserver(m.cfg.NodeIDValue())
	if err != nil {
		return nil, 0, 0, 0, err
	}
	model = antispam.NewBayesModel()
	limit := 500
	if len(dirs) > 1 {
		limit = max(500/len(dirs), 50)
	}
	for idx := range dirs {
		st, oErr := objectstore.OpenExisting(dirs[idx])
		if oErr != nil {
			continue
		}
		nspam += trainBayesFolder(st, model, int64(mapi.PrivateFIDJunk), true, limit)
		nham += trainBayesFolder(st, model, int64(mapi.PrivateFIDInbox), false, limit)
		closeLogged("mailbox store", st)
		nbox++
	}
	return model, nbox, nspam, nham, nil
}

func (m clusterMaint) mergeRemoteBayesModel(ctx context.Context, model *antispam.BayesModel) (nbox, nspam, nham int, err error) {
	for _, srv := range m.remoteServers() {
		resp, cErr := m.bridge.CollectBayes(ctx, srv.ID)
		if cErr != nil {
			return nbox, nspam, nham, fmt.Errorf("collect bayes from node %d: %w", srv.ID, cErr)
		}
		if resp.Model != nil {
			model.Merge(resp.Model)
			nspam += resp.Model.SpamMsgs
			nham += resp.Model.HamMsgs
		}
		nbox += resp.Mailboxes
	}
	return nbox, nspam, nham, nil
}
