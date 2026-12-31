package directory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"hermex/internal/logging"
)

// Named advisory locks that serialize the background loops which must run in
// exactly one process at a time. Each names one loop; a daemon takes the lock for
// the duration of a single pass, so nothing depends on a particular instance
// being "the" leader.
const (
	// LockSendLater guards the scheduled-send sweep. Two sweepers could deliver
	// the same Outbox message twice, in the window between its delivery and its
	// removal from the Outbox.
	LockSendLater = "hermex_sendlater_sweep"
	// LockRelayDrain guards the outbound relay drain. The spool's Claim does not
	// lease the rows it returns, so two drainers would deliver the same recipient
	// twice.
	LockRelayDrain = "hermex_relay_drain"
	// LockDigest guards the quarantine digest pass. Each mailbox's watermark is
	// advanced only after its digest is delivered, so two concurrent passes read
	// the same stale watermark and each sends a full digest, with its own valid
	// release links. The watermark alone dedups passes that do not overlap.
	LockDigest = "hermex_quarantine_digest"
	// LockWebmailSessionPrune and LockAdminSessionPrune guard the two expired-session
	// sweeps. The delete itself is idempotent, so a second pass is harmless; the locks
	// keep several instances from running the same scan against one database every
	// minute. They are separate names because each daemon prunes only its own table,
	// and one shared name would let whichever instance won leave the other table
	// untouched.
	LockWebmailSessionPrune = "hermex_webmail_session_prune"
	LockAdminSessionPrune   = "hermex_admin_session_prune"
	// LockModerationExpire guards the periodic pass that expires timed-out
	// pending moderation queue entries and emits their 5.7.1 DSN notices.
	LockModerationExpire = "hermex_moderation_expire"
	// LockOABRebuildPrefix namespaces per-tenant OAB generation advisory locks.
	LockOABRebuildPrefix = "hermex_oab_rebuild_"
	// LockNotifyPrune guards periodic pruning of aged notify_events rows.
	LockNotifyPrune = "hermex_notify_prune"
	// LockRecoverableSweep guards the Recoverable Items retention purge pass.
	LockRecoverableSweep = "hermex_recoverable_sweep"
	// LockFetchmail guards the fetchmail polling cycle per backend node.
	LockFetchmail = "hermex_fetchmail_poll"
	// LockAlertEval guards periodic threshold alert evaluation so only one admin
	// pod fires or resolves alerts per interval.
	LockAlertEval = "hermex_alert_eval"
	// LockBackupScheduler guards the scheduled backup loop so only one admin
	// pod runs a due backup policy at a time.
	LockBackupScheduler = "hermex_backup_scheduler"
	// LockBackupDrill guards scheduled isolated restore drills across admin pods.
	LockBackupDrill = "hermex_backup_drill"
	// LockMRMSweep guards the Messaging Records Management assistant loop.
	LockMRMSweep = "hermex_mrm_sweep"
	// LockEDiscoveryCleanup guards expired legal export artifact pruning.
	LockEDiscoveryCleanup = "hermex_ediscovery_cleanup"
	// LockClusterRebalance guards automated pod weight rebalancing passes.
	LockClusterRebalance = "hermex_cluster_rebalance"
	// LockDAGReplication guards per-pod continuous DAG replication cycles.
	LockDAGReplication = "hermex_dag_replication"
	// LockUndoSendPrune guards periodic pruning of finished Undo Send queue rows.
	LockUndoSendPrune = "hermex_undo_send_prune"
	// LockWebhookDispatch guards the webhook delivery outbox sweeper across admin instances.
	LockWebhookDispatch = "hermex_webhook_dispatch"
	// LockWebhookPrune guards periodic pruning of completed webhook delivery records.
	LockWebhookPrune = "hermex_webhook_prune"
	// LockSIEMStream guards real-time SIEM audit streaming across admin instances.
	LockSIEMStream = "hermex_siem_stream"
	// LockDKIMRotation guards scheduled DKIM key rotation passes across admin instances.
	LockDKIMRotation = "hermex_dkim_rotation"
	// LockMessageTracePrune guards periodic retention pruning of message trace rows.
	LockMessageTracePrune = "hermex_message_trace_prune"
	// LockZAPClamAVPoll guards ClamAV signature version polling and automatic ZAP sweeps.
	LockZAPClamAVPoll = "hermex_zap_clamav_poll"
	// LockExecutiveBrief guards daily quota snapshots and scheduled executive brief sends.
	LockExecutiveBrief = "hermex_executive_brief"
	// LockPhishingSim guards scheduled phishing simulation launches and campaign expiry sweeps.
	LockPhishingSim = "hermex_phishing_sim"
	// LockWORMArchive guards durable WORM queue sealing passes across admin instances.
	LockWORMArchive = "hermex_worm_archive"
	// LockExpiringGrants guards pre-expiry reminders and expired grant revocations.
	LockExpiringGrants = "hermex_expiring_grants"
	// LockJITGrants guards automatic expiration of privileged JIT grants.
	LockJITGrants = "hermex_jit_grants_sweep"
	// LockLoginAlerts guards new-device/suspicious login alert emails and history retention pruning.
	LockLoginAlerts = "hermex_login_alerts_sweep"
	// LockSPFFlattener guards periodic upstream SPF IP drift checks across admin instances.
	LockSPFFlattener = "hermex_spf_flattener"
	// LockInboundRouteDispatch guards the inbound route webhook outbox sweeper across admin instances.
	LockInboundRouteDispatch = "hermex_inbound_route_dispatch"
	// LockInboundRoutePrune guards periodic pruning of aged inbound deliveries and expired attachments.
	LockInboundRoutePrune = "hermex_inbound_route_prune"
	// LockQuotaWarn guards periodic mailbox quota threshold warning scans per node.
	LockQuotaWarn = "hermex_quota_warning"
	// LockStorageAnalytics guards the daily storage analytics and chargeback snapshot sweep.
	LockStorageAnalytics = "hermex_storage_analytics"
	// LockDNSSync guards scheduled managed DNS drift checks and auto-repair sweeps across admin pods.
	LockDNSSync = "hermex_dns_sync"
	// LockPodDrain serializes controlled pod drain operations on a target node.
	LockPodDrain = "hermex_pod_drain"
	// LockDNSBLMonitor serializes periodic DNSBL reputation sweeps across admin pods.
	LockDNSBLMonitor = "hermex_dnsbl_monitor"
	// LockDeclarativeDrift serializes periodic declarative GitOps baseline drift checks.
	LockDeclarativeDrift = "hermex_declarative_drift"
	// LockMobilePushDispatch serializes mobile push outbox sweeps across notify instances.
	LockMobilePushDispatch = "hermex_mobile_push_dispatch"
	// LockMobilePushPrune serializes periodic pruning of expired mobile push delivery history.
	LockMobilePushPrune = "hermex_mobile_push_prune"
	// LockSMIMELifecycle serializes automated S/MIME enrollment and renewal sweeps.
	LockSMIMELifecycle = "hermex_smime_lifecycle"
	// LockTransactionalPrune serializes periodic pruning of transactional mail usage and idempotency rows.
	LockTransactionalPrune = "hermex_transactional_prune"
	// LockDomainOnboarding serializes periodic DNS TXT ownership verification sweeps across admin pods.
	LockDomainOnboarding = "hermex_domain_onboarding"
	// LockStatusPage serializes periodic public status page component sampling and auto-incident evaluation.
	LockStatusPage = "hermex_status_page"
	// LockSafetyNetPurge serializes expired Safety Net recovery copy cleanup across MTA pods.
	LockSafetyNetPurge = "hermex_safety_net_purge"
	// LockSQLiteMaintenance serializes per-node objectstore SQLite integrity and WAL maintenance passes.
	LockSQLiteMaintenance = "hermex_sqlite_maintenance"
)

// NodeLockName scopes an advisory lock base name by backend node ID while keeping
// node 0 compatible with single-node locks during rolling updates.
func NodeLockName(base string, nodeID int) string {
	if nodeID <= 0 {
		return base
	}
	return fmt.Sprintf("%s_node%d", base, nodeID)
}

// TryLock takes the named advisory lock without waiting and returns a function
// that releases it. ok is false when another instance already holds the lock, in
// which case the caller skips this pass; err reports a database failure, which the
// caller must also treat as "do not run" rather than proceeding unguarded.
//
// The lock is held on one pinned connection, because GET_LOCK is connection
// scoped. That is also what makes it self-healing: an instance that dies mid-pass
// drops its connection, the server releases the lock, and the next instance's next
// tick takes over. Releasing is idempotent and safe to defer.
func (d *SQLDirectory) TryLock(ctx context.Context, name string) (release func(), ok bool, err error) {
	c, err := d.db.Conn(ctx)
	if err != nil {
		return nil, false, err
	}
	var got sql.NullInt64
	// A zero timeout means "report failure immediately" rather than queueing every
	// instance behind the holder, which would pile up passes instead of skipping.
	if err := c.QueryRowContext(ctx, "SELECT GET_LOCK(?, 0)", name).Scan(&got); err != nil {
		return nil, false, errors.Join(err, c.Close())
	}
	if !got.Valid {
		return nil, false, errors.Join(fmt.Errorf("directory: advisory lock %q errored", name), c.Close())
	}
	if got.Int64 != 1 {
		return nil, false, c.Close() // held elsewhere; nil unless the close itself failed
	}
	released := false
	return func() {
		if released {
			return
		}
		released = true
		// Release explicitly so the lock frees the moment the pass ends, then close.
		// A failing RELEASE_LOCK is recorded before closing; closing the connection
		// releases the lock too, which is the guarantee this relies on. Use a
		// cancel-free context so a shutdown mid-pass still runs the release.
		if _, err := c.ExecContext(context.WithoutCancel(ctx), "SELECT RELEASE_LOCK(?)", name); err != nil {
			d.warn("directory.lock_release.fail", err, logging.Fields{"lock": name})
		}
		if err := c.Close(); err != nil {
			d.warn("directory.lock_close.fail", err, logging.Fields{"lock": name})
		}
	}, true, nil
}
