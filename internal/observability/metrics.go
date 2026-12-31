// Package observability provides Prometheus /metrics exposition, OpenTelemetry
// distributed tracing with live DB configuration reload, cluster metric stream
// aggregation, and threshold-based alert evaluation and dispatch.
package observability

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"

	"hermex/internal/objectstore"
)

var (
	regOnce sync.Once
	promReg *prometheus.Registry
	metrics *metricSet

	domainLabelsEnabled atomic.Bool
)

type metricSet struct {
	buildInfo             *prometheus.GaugeVec
	httpRequests          *prometheus.CounterVec
	httpDuration          *prometheus.HistogramVec
	httpInFlight          *prometheus.GaugeVec
	httpRateLimited       *prometheus.CounterVec
	gatewayUpstreamErr    *prometheus.CounterVec
	tcpActive             *prometheus.GaugeVec
	tcpConnectionsTotal   *prometheus.CounterVec
	authFailures          *prometheus.CounterVec
	authLockouts          *prometheus.CounterVec
	smtpMessages          *prometheus.CounterVec
	mtaDeliveries         *prometheus.CounterVec
	relayDeliveries       *prometheus.CounterVec
	relayEgressDelivery   *prometheus.CounterVec
	antispamVerdicts      *prometheus.CounterVec
	avScans               *prometheus.CounterVec
	mailboxFailures       prometheus.Counter
	logDropped            *prometheus.CounterVec
	domainMail            *prometheus.CounterVec
	dnsSyncRuns           *prometheus.CounterVec
	dnsSyncDriftDomains   prometheus.Gauge
	dnsSyncDriftRecords   prometheus.Gauge
	quotaWarningsSent     *prometheus.CounterVec
	quotaWarningMailboxes prometheus.Gauge
	quotaCriticalBoxes    prometheus.Gauge
	clusterPodsDraining   prometheus.Gauge
	clusterPodsMaint      prometheus.Gauge
	clusterPodDrainsTotal *prometheus.CounterVec
	dnsblListedIPs        prometheus.Gauge
	dnsblPausedIPs        prometheus.Gauge
	dnsblChecksTotal      *prometheus.CounterVec
	configDriftChanges    prometheus.Gauge
	configRunsTotal       *prometheus.CounterVec
	tlsHandshakesTotal    *prometheus.CounterVec
	deliverabilityBounces *prometheus.CounterVec
	tlsPQCSharePct        prometheus.Gauge
	tlsPolicyFailRatePct  prometheus.Gauge
	deliverabilityHardPct prometheus.Gauge
	mobilePushDeliveries  *prometheus.CounterVec
	mobilePushDeadTokens  *prometheus.CounterVec
	mobilePushActiveDev   prometheus.Gauge
	mobilePushPending     prometheus.Gauge
	smimeEnrollmentsTotal *prometheus.CounterVec
	gatewayEncryptTotal   *prometheus.CounterVec
	smimeExpiringCerts    prometheus.Gauge
	relayLaneDeliveries   *prometheus.CounterVec
	relayLaneQueueDepth   *prometheus.GaugeVec
	spamTrapHits          *prometheus.CounterVec
	spamTrapBayes         *prometheus.CounterVec
	spamTrapBlocks        *prometheus.CounterVec
	routingMatrixMatches  *prometheus.CounterVec
	ipDefenseFails        *prometheus.CounterVec
	ipDefenseBans         *prometheus.CounterVec
	ipDefenseBlocks       *prometheus.CounterVec
	ipDefenseTarpits      *prometheus.CounterVec
	ipDefenseActiveBans   prometheus.Gauge
}

func initRegistry() (*prometheus.Registry, *metricSet) {
	regOnce.Do(func() {
		r := prometheus.NewRegistry()
		r.MustRegister(collectors.NewGoCollector())
		r.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
		ms := newMetricSet(r)
		promReg = r
		metrics = ms
	})
	return promReg, metrics
}

func newMetricSet(r *prometheus.Registry) *metricSet {
	ms := &metricSet{
		buildInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "hermex_build_info",
			Help: "Build metadata for the running hermEX service.",
		}, []string{"service", "version", "commit"}),
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_http_requests_total",
			Help: "Total HTTP requests handled grouped by subsystem, method and status class.",
		}, []string{"subsystem", "method", "status_class"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "hermex_http_request_duration_seconds",
			Help:    "HTTP request latency distribution in seconds.",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
		}, []string{"subsystem", "method"}),
		httpInFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "hermex_http_requests_in_flight",
			Help: "Current number of active in-flight HTTP requests per subsystem.",
		}, []string{"subsystem"}),
		httpRateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_http_rate_limited_total",
			Help: "Total HTTP requests rejected with 429 by the rate limiter.",
		}, []string{"subsystem"}),
		gatewayUpstreamErr: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_gateway_upstream_errors_total",
			Help: "Total backend proxy errors encountered by the gateway.",
		}, []string{"route"}),
		tcpActive: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "hermex_tcp_connections_active",
			Help: "Current active TCP client connections by mail protocol.",
		}, []string{"protocol"}),
		tcpConnectionsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_tcp_connections_total",
			Help: "Total TCP connections by mail protocol and outcome.",
		}, []string{"protocol", "outcome"}),
		authFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_auth_failures_total",
			Help: "Total authentication failures recorded by the brute-force limiter.",
		}, []string{"subsystem"}),
		authLockouts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_auth_lockouts_total",
			Help: "Total authentication lockouts triggered by the brute-force limiter.",
		}, []string{"subsystem"}),
		smtpMessages: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_smtp_messages_total",
			Help: "Total inbound or submission SMTP transactions by outcome.",
		}, []string{"result"}),
		mtaDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_mta_deliveries_total",
			Help: "Total local mailbox delivery outcomes processed by the MTA.",
		}, []string{"result"}),
		relayDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_relay_deliveries_total",
			Help: "Total outbound relay delivery outcomes.",
		}, []string{"result"}),
		relayEgressDelivery: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_relay_egress_deliveries_total",
			Help: "Total outbound relay delivery attempts grouped by egress pool, IP, and outcome.",
		}, []string{"pool", "ip", "result"}),
		antispamVerdicts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_antispam_verdicts_total",
			Help: "Total antispam scoring outcomes with SPF, DKIM and DMARC results.",
		}, []string{"verdict", "spf", "dkim", "dmarc"}),
		avScans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_av_scans_total",
			Help: "Total antivirus scan results.",
		}, []string{"result"}),
		mailboxFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "hermex_mailbox_failures_total",
			Help: "Total unusable mailbox errors encountered during delivery.",
		}),
		logDropped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_log_dropped_total",
			Help: "Total log events dropped or spilled by the central logging pipeline.",
		}, []string{"kind"}),
		domainMail: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_domain_mail_total",
			Help: "Mail flow outcomes labeled by domain when domain labels are enabled.",
		}, []string{"domain", "direction", "result"}),
		dnsSyncRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_dns_sync_runs_total",
			Help: "Total managed DNS synchronization runs grouped by trigger and status.",
		}, []string{"trigger", "status"}),
		dnsSyncDriftDomains: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_dns_sync_drift_domains",
			Help: "Current number of enabled domains with unresolved DNS drift.",
		}),
		dnsSyncDriftRecords: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_dns_sync_drift_records",
			Help: "Current total count of drifted DNS records across enabled domains.",
		}),
		quotaWarningsSent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_quota_warnings_sent_total",
			Help: "Total mailbox quota warnings sent grouped by threshold and recipient role.",
		}, []string{"threshold", "recipient"}),
		quotaWarningMailboxes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_quota_warning_mailboxes",
			Help: "Current count of mailboxes at or above a quota warning threshold.",
		}),
		quotaCriticalBoxes: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_quota_critical_mailboxes",
			Help: "Current count of mailboxes at or above critical (>=95%) quota threshold.",
		}),
		clusterPodsDraining: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_cluster_pods_draining",
			Help: "Current count of enabled cluster pods in draining state.",
		}),
		clusterPodsMaint: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_cluster_pods_maintenance",
			Help: "Current count of enabled cluster pods in maintenance state.",
		}),
		clusterPodDrainsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_cluster_pod_drains_total",
			Help: "Total controlled pod drain workflows grouped by outcome.",
		}, []string{"outcome"}),
		dnsblListedIPs: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_dnsbl_listed_ips",
			Help: "Current count of monitored outbound or server IPs listed on a DNSBL.",
		}),
		dnsblPausedIPs: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_dnsbl_paused_ips",
			Help: "Current count of monitored IPs automatically paused due to DNSBL listings.",
		}),
		dnsblChecksTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_dnsbl_checks_total",
			Help: "Total DNSBL reputation check runs grouped by trigger and outcome.",
		}, []string{"trigger", "outcome"}),
		configDriftChanges: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_config_drift_changes",
			Help: "Current count of pending configuration drift changes against the declarative baseline.",
		}),
		configRunsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_config_runs_total",
			Help: "Total declarative config plan/apply/drift runs grouped by action and status.",
		}, []string{"action", "status"}),
		tlsHandshakesTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_tls_handshakes_total",
			Help: "Total observed TLS handshakes grouped by direction, protocol, version, curve, policy, and outcome.",
		}, []string{"direction", "protocol", "version", "curve", "policy", "outcome"}),
		deliverabilityBounces: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_deliverability_bounces_total",
			Help: "Total outbound bounce and deferral events grouped by RFC 3463 category and kind.",
		}, []string{"category", "kind"}),
		tlsPQCSharePct: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_tls_pqc_share_pct",
			Help: "Percentage of observed TLS sessions using post-quantum hybrid key exchange.",
		}),
		tlsPolicyFailRatePct: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_tls_policy_failure_rate_pct",
			Help: "Percentage of DANE/MTA-STS reported sessions ending in policy failure.",
		}),
		deliverabilityHardPct: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_deliverability_hard_bounce_rate_pct",
			Help: "Percentage of tracked messages ending in hard bounce or rejection.",
		}),
		mobilePushDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_mobile_push_deliveries_total",
			Help: "Total mobile push deliveries attempted by provider and outcome.",
		}, []string{"provider", "outcome"}),
		mobilePushDeadTokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_mobile_push_dead_tokens_total",
			Help: "Total mobile push device tokens marked invalid after dead-token responses.",
		}, []string{"provider"}),
		mobilePushActiveDev: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_mobile_push_active_devices",
			Help: "Current number of active registered mobile push devices.",
		}),
		mobilePushPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_mobile_push_queue_pending",
			Help: "Current number of pending or retrying mobile push deliveries.",
		}),
		smimeEnrollmentsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_smime_enrollments_total",
			Help: "Total automated S/MIME certificate enrollment and renewal attempts by protocol and outcome.",
		}, []string{"protocol", "outcome"}),
		gatewayEncryptTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_gateway_encryptions_total",
			Help: "Total outbound gateway automatic encryption decisions by protocol and outcome.",
		}, []string{"protocol", "outcome"}),
		smimeExpiringCerts: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_smime_expiring_certs",
			Help: "Current count of managed S/MIME user certificates expiring within 30 days.",
		}),
		relayLaneDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_relay_lane_deliveries_total",
			Help: "Total outbound relay delivery outcomes grouped by priority lane and result.",
		}, []string{"lane", "result"}),
		relayLaneQueueDepth: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "hermex_relay_lane_queue_depth",
			Help: "Current outbound relay queue depth grouped by priority lane.",
		}, []string{"lane"}),
		spamTrapHits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_spam_trap_hits_total",
			Help: "Total SMTP hits against spam trap addresses grouped by trap type and action.",
		}, []string{"trap_type", "action"}),
		spamTrapBayes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_spam_trap_bayes_trained_total",
			Help: "Total automatic Bayes training outcomes from spam trap hits.",
		}, []string{"result"}),
		spamTrapBlocks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_spam_trap_blocks_total",
			Help: "Total automatic blocks triggered by spam trap hits grouped by target kind.",
		}, []string{"kind"}),
		routingMatrixMatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_routing_matrix_matches_total",
			Help: "Total recipient routing matrix rule matches grouped by target type and action.",
		}, []string{"target_type", "action"}),
		ipDefenseFails: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_ip_defense_failures_total",
			Help: "Total IP defense failure events grouped by protocol and kind.",
		}, []string{"protocol", "kind"}),
		ipDefenseBans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_ip_defense_bans_total",
			Help: "Total automatic IP/CIDR bans grouped by protocol and kind.",
		}, []string{"protocol", "kind"}),
		ipDefenseBlocks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_ip_defense_blocks_total",
			Help: "Total blocked connections or requests from banned IPs grouped by protocol.",
		}, []string{"protocol"}),
		ipDefenseTarpits: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "hermex_ip_defense_tarpits_total",
			Help: "Total tarpit delays applied grouped by protocol and kind.",
		}, []string{"protocol", "kind"}),
		ipDefenseActiveBans: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "hermex_ip_defense_active_bans",
			Help: "Current number of active IP/CIDR bans in the local snapshot.",
		}),
	}
	registerMetricSet(r, ms)
	r.MustRegister(newSQLiteLockCollector())
	return ms
}

type sqliteLockCollector struct {
	busyDesc       *prometheus.Desc
	contentionDesc *prometheus.Desc
	waitSecDesc    *prometheus.Desc
	flockBusyDesc  *prometheus.Desc
	flockContDesc  *prometheus.Desc
}

func newSQLiteLockCollector() *sqliteLockCollector {
	return &sqliteLockCollector{
		busyDesc: prometheus.NewDesc(
			"hermex_sqlite_busy_total",
			"Total SQLite SQLITE_BUSY or SQLITE_LOCKED errors observed in objectstore.",
			nil, nil,
		),
		contentionDesc: prometheus.NewDesc(
			"hermex_sqlite_contention_total",
			"Total SQLite transactions waiting >=10ms or failing with busy/locked.",
			nil, nil,
		),
		waitSecDesc: prometheus.NewDesc(
			"hermex_sqlite_lock_wait_seconds_total",
			"Cumulative seconds spent waiting on contended SQLite transactions or mailbox flocks.",
			nil, nil,
		),
		flockBusyDesc: prometheus.NewDesc(
			"hermex_sqlite_flock_busy_total",
			"Total mailbox advisory flock acquisitions that timed out or failed busy.",
			nil, nil,
		),
		flockContDesc: prometheus.NewDesc(
			"hermex_sqlite_flock_contention_total",
			"Total mailbox advisory flock EWOULDBLOCK contention events.",
			nil, nil,
		),
	}
}

func (c *sqliteLockCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.busyDesc
	ch <- c.contentionDesc
	ch <- c.waitSecDesc
	ch <- c.flockBusyDesc
	ch <- c.flockContDesc
}

func (c *sqliteLockCollector) Collect(ch chan<- prometheus.Metric) {
	st := objectstore.LockMetrics()
	ch <- prometheus.MustNewConstMetric(c.busyDesc, prometheus.CounterValue, float64(st.SQLiteBusyTotal))
	ch <- prometheus.MustNewConstMetric(c.contentionDesc, prometheus.CounterValue, float64(st.SQLiteContentionTotal))
	ch <- prometheus.MustNewConstMetric(c.waitSecDesc, prometheus.CounterValue, float64(st.SQLiteLockWaitNanos)/1e9)
	ch <- prometheus.MustNewConstMetric(c.flockBusyDesc, prometheus.CounterValue, float64(st.FlockBusyTotal))
	ch <- prometheus.MustNewConstMetric(c.flockContDesc, prometheus.CounterValue, float64(st.FlockContentionTotal))
}

func registerMetricSet(r *prometheus.Registry, ms *metricSet) {
	r.MustRegister(
		ms.buildInfo, ms.httpRequests, ms.httpDuration, ms.httpInFlight, ms.httpRateLimited,
		ms.gatewayUpstreamErr, ms.tcpActive, ms.tcpConnectionsTotal, ms.authFailures,
		ms.authLockouts, ms.smtpMessages, ms.mtaDeliveries, ms.relayDeliveries, ms.relayEgressDelivery,
		ms.antispamVerdicts, ms.avScans, ms.mailboxFailures, ms.logDropped, ms.domainMail,
		ms.dnsSyncRuns, ms.dnsSyncDriftDomains, ms.dnsSyncDriftRecords,
		ms.quotaWarningsSent, ms.quotaWarningMailboxes, ms.quotaCriticalBoxes,
		ms.clusterPodsDraining, ms.clusterPodsMaint, ms.clusterPodDrainsTotal,
		ms.dnsblListedIPs, ms.dnsblPausedIPs, ms.dnsblChecksTotal,
		ms.configDriftChanges, ms.configRunsTotal,
		ms.tlsHandshakesTotal, ms.deliverabilityBounces,
		ms.tlsPQCSharePct, ms.tlsPolicyFailRatePct, ms.deliverabilityHardPct,
		ms.mobilePushDeliveries, ms.mobilePushDeadTokens, ms.mobilePushActiveDev, ms.mobilePushPending,
		ms.smimeEnrollmentsTotal, ms.gatewayEncryptTotal, ms.smimeExpiringCerts,
		ms.relayLaneDeliveries, ms.relayLaneQueueDepth,
		ms.spamTrapHits, ms.spamTrapBayes, ms.spamTrapBlocks, ms.routingMatrixMatches,
		ms.ipDefenseFails, ms.ipDefenseBans, ms.ipDefenseBlocks, ms.ipDefenseTarpits, ms.ipDefenseActiveBans,
	)
}

// Registry returns the dedicated Prometheus registry for the current daemon.
func Registry() *prometheus.Registry {
	r, ms := initRegistry()
	if ms == nil {
		return r
	}
	return r
}

// GatherFamilies gathers current metric families from the daemon registry.
func GatherFamilies() ([]*dto.MetricFamily, error) {
	return Registry().Gather()
}

// InitService registers service identity metadata on hermex_build_info.
func InitService(service, version, commit string) {
	_, ms := initRegistry()
	ms.buildInfo.Reset()
	ms.buildInfo.WithLabelValues(service, version, commit).Set(1)
}

// MetricsHandler returns the HTTP handler serving GET /metrics in Prometheus format.
func MetricsHandler() http.Handler {
	return promhttp.HandlerFor(Registry(), promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})
}

// SetDomainLabelsEnabled toggles recording of domain-labeled mail metrics at runtime.
func SetDomainLabelsEnabled(enabled bool) {
	domainLabelsEnabled.Store(enabled)
}

// DomainLabelsEnabled reports whether optional domain labels are currently enabled.
func DomainLabelsEnabled() bool {
	return domainLabelsEnabled.Load()
}

// RecordHTTPRequest records request counter and latency histogram for HTTP servers.
func RecordHTTPRequest(subsystem, method string, status int, dur time.Duration) {
	_, ms := initRegistry()
	ms.httpRequests.WithLabelValues(subsystem, method, statusClass(status)).Inc()
	ms.httpDuration.WithLabelValues(subsystem, method).Observe(dur.Seconds())
}

// IncHTTPInFlight increments active HTTP requests for subsystem.
func IncHTTPInFlight(subsystem string) {
	_, ms := initRegistry()
	ms.httpInFlight.WithLabelValues(subsystem).Inc()
}

// DecHTTPInFlight decrements active HTTP requests for subsystem.
func DecHTTPInFlight(subsystem string) {
	_, ms := initRegistry()
	ms.httpInFlight.WithLabelValues(subsystem).Dec()
}

// RecordHTTPRateLimit increments the HTTP rate-limiter refusal counter.
func RecordHTTPRateLimit(subsystem string) {
	_, ms := initRegistry()
	ms.httpRateLimited.WithLabelValues(subsystem).Inc()
}

// RecordGatewayUpstreamError increments gateway backend error counter for route.
func RecordGatewayUpstreamError(route string) {
	_, ms := initRegistry()
	ms.gatewayUpstreamErr.WithLabelValues(route).Inc()
}

func statusClass(code int) string {
	if code <= 0 {
		return "unknown"
	}
	return strconv.Itoa(code/100) + "xx"
}

// TCPObserver implements lifecycle.ConnObserver to export TCP connection metrics.
type TCPObserver struct {
	proto string
}

// NewTCPObserver builds a connection observer for protocol (smtp, imap, pop3, sieve).
func NewTCPObserver(proto string) TCPObserver {
	return TCPObserver{proto: proto}
}

// OnAccept records an accepted TCP client connection.
func (o TCPObserver) OnAccept() {
	_, ms := initRegistry()
	ms.tcpActive.WithLabelValues(o.proto).Inc()
	ms.tcpConnectionsTotal.WithLabelValues(o.proto, "accepted").Inc()
}

// OnClose decrements the active connection gauge when a session closes.
func (o TCPObserver) OnClose() {
	_, ms := initRegistry()
	ms.tcpActive.WithLabelValues(o.proto).Dec()
}

// OnRefuse records a connection refused by the admission gate.
func (o TCPObserver) OnRefuse() {
	_, ms := initRegistry()
	ms.tcpConnectionsTotal.WithLabelValues(o.proto, "refused").Inc()
}

// OnPanic records a recovered connection handler panic.
func (o TCPObserver) OnPanic() {
	_, ms := initRegistry()
	ms.tcpConnectionsTotal.WithLabelValues(o.proto, "panic").Inc()
}

// RecordAuthFailure increments auth failures for subsystem.
func RecordAuthFailure(subsystem string) {
	_, ms := initRegistry()
	ms.authFailures.WithLabelValues(subsystem).Inc()
}

// RecordAuthLockout increments auth lockouts for subsystem.
func RecordAuthLockout(subsystem string) {
	_, ms := initRegistry()
	ms.authLockouts.WithLabelValues(subsystem).Inc()
}

// RecordSMTPMessage increments inbound/submission SMTP transaction counters.
func RecordSMTPMessage(result, domain string) {
	_, ms := initRegistry()
	ms.smtpMessages.WithLabelValues(result).Inc()
	recordDomainMetric(ms, domain, "inbound", result)
}

// RecordMTADelivery increments local MTA delivery counters.
func RecordMTADelivery(result, domain string) {
	_, ms := initRegistry()
	ms.mtaDeliveries.WithLabelValues(result).Inc()
	recordDomainMetric(ms, domain, "local", result)
}

// RecordRelayDelivery increments outbound relay delivery counters.
func RecordRelayDelivery(result, domain string) {
	_, ms := initRegistry()
	ms.relayDeliveries.WithLabelValues(result).Inc()
	recordDomainMetric(ms, domain, "outbound", result)
}

// RecordEgressDelivery increments per-pool/per-IP outbound relay egress counters.
func RecordEgressDelivery(pool, ip, result string) {
	_, ms := initRegistry()
	ms.relayEgressDelivery.WithLabelValues(
		nonEmptyLabel(pool),
		nonEmptyLabel(ip),
		nonEmptyLabel(result),
	).Inc()
}

func recordDomainMetric(ms *metricSet, domain, direction, result string) {
	if !domainLabelsEnabled.Load() {
		return
	}
	clean := strings.ToLower(strings.TrimSpace(domain))
	if clean == "" {
		return
	}
	ms.domainMail.WithLabelValues(clean, direction, result).Inc()
}

// RecordAntispam increments antispam verdict counters.
func RecordAntispam(verdict, spf, dkim, dmarc string) {
	_, ms := initRegistry()
	ms.antispamVerdicts.WithLabelValues(
		nonEmptyLabel(verdict),
		nonEmptyLabel(spf),
		nonEmptyLabel(dkim),
		nonEmptyLabel(dmarc),
	).Inc()
}

func nonEmptyLabel(v string) string {
	clean := strings.ToLower(strings.TrimSpace(v))
	if clean == "" {
		return "none"
	}
	return clean
}

// RecordAVScan increments antivirus scan result counters.
func RecordAVScan(result string) {
	_, ms := initRegistry()
	ms.avScans.WithLabelValues(nonEmptyLabel(result)).Inc()
}

// RecordMailboxFailure increments unusable mailbox failure counter.
func RecordMailboxFailure() {
	_, ms := initRegistry()
	ms.mailboxFailures.Inc()
}

// RecordLogDropped increments dropped/spilled log counters for kind (sql, spill, stderr).
func RecordLogDropped(kind string) {
	_, ms := initRegistry()
	ms.logDropped.WithLabelValues(nonEmptyLabel(kind)).Inc()
}

// RecordDNSSyncRun increments managed DNS synchronization run counters by trigger and status.
func RecordDNSSyncRun(trigger, status string) {
	_, ms := initRegistry()
	ms.dnsSyncRuns.WithLabelValues(nonEmptyLabel(trigger), nonEmptyLabel(status)).Inc()
}

// SetDNSSyncDriftGauges updates current unresolved DNS drift gauges.
func SetDNSSyncDriftGauges(domains, records int64) {
	_, ms := initRegistry()
	ms.dnsSyncDriftDomains.Set(float64(domains))
	ms.dnsSyncDriftRecords.Set(float64(records))
}

// RecordQuotaWarningSent increments the quota warning counter for threshold and recipient role.
func RecordQuotaWarningSent(thresholdPct int, recipient string) {
	_, ms := initRegistry()
	ms.quotaWarningsSent.WithLabelValues(strconv.Itoa(thresholdPct), nonEmptyLabel(recipient)).Inc()
}

// SetQuotaWarningGauges updates current counts of warned and critical mailboxes.
func SetQuotaWarningGauges(warned, critical int) {
	_, ms := initRegistry()
	ms.quotaWarningMailboxes.Set(float64(warned))
	ms.quotaCriticalBoxes.Set(float64(critical))
}

// SetClusterDrainGauges updates counts of enabled pods currently draining or in maintenance.
func SetClusterDrainGauges(draining, maintenance int) {
	_, ms := initRegistry()
	ms.clusterPodsDraining.Set(float64(draining))
	ms.clusterPodsMaint.Set(float64(maintenance))
}

// RecordPodDrain increments the pod drain workflow outcome counter.
func RecordPodDrain(outcome string) {
	_, ms := initRegistry()
	ms.clusterPodDrainsTotal.WithLabelValues(nonEmptyLabel(outcome)).Inc()
}

// SetDNSBLGauges updates current counts of DNSBL-listed and DNSBL-paused IPs.
func SetDNSBLGauges(listed, paused int) {
	_, ms := initRegistry()
	ms.dnsblListedIPs.Set(float64(listed))
	ms.dnsblPausedIPs.Set(float64(paused))
}

// RecordDNSBLCheck increments DNSBL reputation check run counters by trigger and outcome.
func RecordDNSBLCheck(trigger, outcome string) {
	_, ms := initRegistry()
	ms.dnsblChecksTotal.WithLabelValues(nonEmptyLabel(trigger), nonEmptyLabel(outcome)).Inc()
}

// SetConfigDriftGauge updates the current pending declarative config drift count.
func SetConfigDriftGauge(changes int) {
	_, ms := initRegistry()
	ms.configDriftChanges.Set(float64(changes))
}

// RecordConfigRun increments declarative config run counters by action and status.
func RecordConfigRun(action, status string) {
	_, ms := initRegistry()
	ms.configRunsTotal.WithLabelValues(nonEmptyLabel(action), nonEmptyLabel(status)).Inc()
}

// RecordMobilePushDelivery increments mobile push delivery outcomes by provider.
func RecordMobilePushDelivery(provider, outcome string) {
	_, ms := initRegistry()
	ms.mobilePushDeliveries.WithLabelValues(nonEmptyLabel(provider), nonEmptyLabel(outcome)).Inc()
}

// RecordMobilePushDeadToken increments dead-token invalidation counters by provider.
func RecordMobilePushDeadToken(provider string) {
	_, ms := initRegistry()
	ms.mobilePushDeadTokens.WithLabelValues(nonEmptyLabel(provider)).Inc()
}

// SetMobilePushGauges updates active device and queued delivery gauges.
func SetMobilePushGauges(activeDevices, pendingDeliveries int64) {
	_, ms := initRegistry()
	ms.mobilePushActiveDev.Set(float64(activeDevices))
	ms.mobilePushPending.Set(float64(pendingDeliveries))
}

// RecordSMIMEEnrollment increments automated S/MIME enrollment outcomes by protocol.
func RecordSMIMEEnrollment(protocol, outcome string) {
	_, ms := initRegistry()
	ms.smimeEnrollmentsTotal.WithLabelValues(nonEmptyLabel(protocol), nonEmptyLabel(outcome)).Inc()
}

// RecordGatewayEncryption increments outbound gateway encryption outcomes by protocol.
func RecordGatewayEncryption(protocol, outcome string) {
	_, ms := initRegistry()
	ms.gatewayEncryptTotal.WithLabelValues(nonEmptyLabel(protocol), nonEmptyLabel(outcome)).Inc()
}

// SetSMIMEExpiringCertsGauge updates the expiring managed S/MIME certificate gauge.
func SetSMIMEExpiringCertsGauge(count int) {
	_, ms := initRegistry()
	ms.smimeExpiringCerts.Set(float64(count))
}

// RecordRelayLaneDelivery increments per-lane outbound relay delivery outcomes.
func RecordRelayLaneDelivery(lane, result string) {
	_, ms := initRegistry()
	ms.relayLaneDeliveries.WithLabelValues(nonEmptyLabel(lane), nonEmptyLabel(result)).Inc()
}

// SetRelayLaneQueueDepth updates current queue depth gauges per priority lane.
func SetRelayLaneQueueDepth(high, normal, bulk int) {
	_, ms := initRegistry()
	ms.relayLaneQueueDepth.WithLabelValues("high").Set(float64(high))
	ms.relayLaneQueueDepth.WithLabelValues("normal").Set(float64(normal))
	ms.relayLaneQueueDepth.WithLabelValues("bulk").Set(float64(bulk))
}

// RecordSpamTrapHit increments the spam trap hit counter.
func RecordSpamTrapHit(trapType, action string) {
	_, ms := initRegistry()
	ms.spamTrapHits.WithLabelValues(nonEmptyLabel(trapType), nonEmptyLabel(action)).Inc()
}

// RecordSpamTrapBayes increments the spam trap Bayes training outcome counter.
func RecordSpamTrapBayes(result string) {
	_, ms := initRegistry()
	ms.spamTrapBayes.WithLabelValues(nonEmptyLabel(result)).Inc()
}

// RecordSpamTrapBlock increments the spam trap automatic block counter.
func RecordSpamTrapBlock(kind string) {
	_, ms := initRegistry()
	ms.spamTrapBlocks.WithLabelValues(nonEmptyLabel(kind)).Inc()
}

// RecordRoutingMatrixMatch increments the recipient routing matrix match counter.
func RecordRoutingMatrixMatch(targetType, action string) {
	_, ms := initRegistry()
	ms.routingMatrixMatches.WithLabelValues(nonEmptyLabel(targetType), nonEmptyLabel(action)).Inc()
}

// RecordIPDefenseEvent updates Prometheus metrics for IP defense callbacks.
func RecordIPDefenseEvent(event, protocol, kind string, activeBans int64) {
	_, ms := initRegistry()
	switch event {
	case "fail":
		ms.ipDefenseFails.WithLabelValues(nonEmptyLabel(protocol), nonEmptyLabel(kind)).Inc()
	case "ban":
		ms.ipDefenseBans.WithLabelValues(nonEmptyLabel(protocol), nonEmptyLabel(kind)).Inc()
	case "block":
		ms.ipDefenseBlocks.WithLabelValues(nonEmptyLabel(protocol)).Inc()
	case "tarpit":
		ms.ipDefenseTarpits.WithLabelValues(nonEmptyLabel(protocol), nonEmptyLabel(kind)).Inc()
	case "snapshot":
		ms.ipDefenseActiveBans.Set(float64(activeBans))
	}
}
