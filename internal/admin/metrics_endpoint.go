package admin

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"

	"hermex/internal/cluster"
	"hermex/internal/directory"
	"hermex/internal/logging"
	"hermex/internal/observability"
	"hermex/internal/serve"
)

const promTextContentType = "text/plain; version=0.0.4; charset=utf-8"

// handleMetrics serves federated Prometheus metrics from all cluster daemons
// alongside cluster-level gauges (health, relay queue, TLS expiry, alert state,
// and recent mailbox failures). Requires metrics_enabled=true and either a
// valid Bearer token or SystemAdmin / SystemAdminRO Basic or session auth.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeMetrics(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	streams := s.collectClusterMetricStreams(ctx)
	extra := s.collectClusterGauges(ctx)
	body, err := observability.MergePrometheusStreams(streams, extra)
	if err != nil {
		s.fail(w, "failed to aggregate metrics", err, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", promTextContentType)
	w.Header().Set("Cache-Control", "no-store")
	if _, werr := w.Write(body); werr != nil {
		s.logger.Emit(logging.Event{
			Level:     logging.LevelWarn,
			Subsystem: logging.Admin,
			Name:      "admin_metrics_write_error",
			Err:       werr.Error(),
		})
	}
}

func (s *Server) authorizeMetrics(w http.ResponseWriter, r *http.Request) bool {
	cfg, err := s.dir.GetObservabilitySettings()
	if err != nil {
		s.fail(w, "server error", err, http.StatusInternalServerError)
		return false
	}
	if !cfg.MetricsEnabled {
		http.Error(w, "metrics endpoint disabled", http.StatusNotFound)
		return false
	}
	if tok, hasBearer := parseBearerToken(r.Header.Get("Authorization")); hasBearer {
		return verifyMetricsBearer(w, cfg.MetricsBearerHash, tok)
	}
	return s.authorizeMetricsOperator(w, r)
}

func parseBearerToken(header string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(header))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "bearer") {
		return "", false
	}
	return fields[1], true
}

func verifyMetricsBearer(w http.ResponseWriter, expectedHash, rawToken string) bool {
	if expectedHash == "" || strings.TrimSpace(rawToken) == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermex-metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	gotHash := directory.HashMetricsToken(rawToken)
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="hermex-metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) authorizeMetricsOperator(w http.ResponseWriter, r *http.Request) bool {
	if user, pass, hasBasic := r.BasicAuth(); hasBasic {
		uid, _, ok, err := s.authAdmin(user, pass)
		if err != nil {
			s.fail(w, "server error", err, http.StatusInternalServerError)
			return false
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="hermex-metrics"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		if !s.isSystemReadAdmin(uid) {
			http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
			return false
		}
		serve.SetUser(r, user)
		return true
	}
	return s.authorizeMetricsSession(w, r)
}

func (s *Server) authorizeMetricsSession(w http.ResponseWriter, r *http.Request) bool {
	if ic, ok := r.Context().Value(mcpInternalKey{}).(mcpInternalCall); ok {
		if !s.isSystemReadAdmin(ic.claims.UserID) {
			http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
			return false
		}
		return true
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	cl, err := verifyToken(s.secret, c.Value)
	if err != nil || cl.Pending || !s.sessionActive(cl) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if !s.isSystemReadAdmin(cl.UserID) {
		http.Error(w, "forbidden: requires a system administrator", http.StatusForbidden)
		return false
	}
	serve.SetUser(r, cl.Login)
	return true
}

func (s *Server) collectClusterMetricStreams(ctx context.Context) []observability.NamedStream {
	var streams []observability.NamedStream
	streams = append(streams, s.scrapeLocalHealthTargets(ctx)...)
	if !hasServiceStream(streams, "admin") {
		if selfStream, ok := localAdminMetricStream(s.nodeID); ok {
			streams = append(streams, selfStream)
		}
	}
	streams = append(streams, s.scrapeRemotePodMetrics(ctx)...)
	return streams
}

func hasServiceStream(streams []observability.NamedStream, svc string) bool {
	for _, st := range streams {
		if strings.EqualFold(st.Service, svc) {
			return true
		}
	}
	return false
}

func localAdminMetricStream(nodeID int) (observability.NamedStream, bool) {
	fams, err := observability.GatherFamilies()
	if err != nil {
		return observability.NamedStream{}, false
	}
	var buf bytes.Buffer
	for _, fam := range fams {
		if _, ferr := expfmt.MetricFamilyToText(&buf, fam); ferr != nil {
			return observability.NamedStream{}, false
		}
	}
	return observability.NamedStream{
		Service: "admin",
		NodeID:  nodeID,
		Body:    buf.Bytes(),
	}, true
}

func (s *Server) scrapeLocalHealthTargets(ctx context.Context) []observability.NamedStream {
	targets, err := s.dir.ListHealthTargets()
	if err != nil || len(targets) == 0 {
		return nil
	}
	out := make([]observability.NamedStream, len(targets))
	client := &http.Client{Timeout: 3 * time.Second}
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, tgt directory.HealthTarget) {
			defer wg.Done()
			if body, ok := fetchTargetMetrics(ctx, client, metricsURLFromHealth(tgt.URL)); ok {
				out[idx] = observability.NamedStream{Service: tgt.Name, NodeID: s.nodeID, Body: body}
			}
		}(i, t)
	}
	wg.Wait()
	return compactNonEmptyStreams(out)
}

func compactNonEmptyStreams(in []observability.NamedStream) []observability.NamedStream {
	var out []observability.NamedStream
	for _, st := range in {
		if len(st.Body) > 0 {
			out = append(out, st)
		}
	}
	return out
}

func metricsURLFromHealth(healthURL string) string {
	trimmed := strings.TrimSpace(healthURL)
	trimmed = strings.TrimSuffix(trimmed, "/healthz")
	return strings.TrimRight(trimmed, "/") + "/metrics"
}

func fetchTargetMetrics(ctx context.Context, client *http.Client, targetURL string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	cerr := resp.Body.Close()
	if rerr != nil || cerr != nil || resp.StatusCode != http.StatusOK {
		return nil, false
	}
	return raw, true
}

func (s *Server) scrapeRemotePodMetrics(ctx context.Context) []observability.NamedStream {
	if s.bridge == nil {
		return nil
	}
	servers, err := s.dir.ListServers()
	if err != nil {
		return nil
	}
	remotes := filterRemoteEnabledServers(servers, s.nodeID)
	if len(remotes) == 0 {
		return nil
	}
	perPod := make([][]observability.NamedStream, len(remotes))
	var wg sync.WaitGroup
	for i := range remotes {
		wg.Add(1)
		go func(idx int, pod directory.Server) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			resp, rerr := s.bridge.AdminMetrics(pctx, pod.ID)
			if rerr != nil {
				return
			}
			for _, st := range resp.Streams {
				perPod[idx] = append(perPod[idx], observability.NamedStream{
					Service: st.Service,
					NodeID:  pod.ID,
					Body:    []byte(st.Body),
				})
			}
		}(i, remotes[i])
	}
	wg.Wait()
	var out []observability.NamedStream
	for _, list := range perPod {
		out = append(out, list...)
	}
	return out
}

func (s *Server) collectClusterGauges(ctx context.Context) []*dto.MetricFamily {
	now := time.Now()
	var fams []*dto.MetricFamily
	fams = append(fams, s.healthGaugeFamilies(ctx)...)
	fams = append(fams, s.queueGaugeFamilies()...)
	if certs, err := s.dir.ListTLSCerts(); err == nil && len(certs) > 0 {
		fams = append(fams, tlsExpiryGaugeFamily(certs, now))
	}
	if rules, err := s.dir.ListAlertRules(); err == nil {
		fams = append(fams, alertStateGaugeFamilies(rules)...)
	}
	since := now.Add(-24 * time.Hour).UnixNano()
	if cnt, err := s.dir.CountRecentLogEvents(ctx, []string{mailboxUnusableEvent}, since); err == nil {
		fams = append(fams, observability.BuildGaugeFamily(
			"hermex_mailbox_failures_recent",
			"Recent permanent mailbox delivery failure events in the last 24 hours.",
			[]observability.GaugeSample{{Labels: map[string]string{"window": "24h"}, Value: float64(cnt)}},
		))
	}
	if bStats, err := s.dir.GetBackupStats(); err == nil {
		fams = append(fams, backupGaugeFamilies(bStats)...)
	}
	s.refreshControlPlaneGauges()
	fams = append(fams, s.clusterHAMetricFamilies()...)
	fams = append(fams, s.dagMetricFamilies()...)
	return fams
}

func (s *Server) refreshControlPlaneGauges() {
	if dStats, err := s.dir.GetDNSSyncStats(); err == nil {
		observability.SetDNSSyncDriftGauges(dStats.DriftDomains, dStats.DriftRecords)
	}
	if qStats, err := s.dir.GetQuotaWarningStats(); err == nil {
		observability.SetQuotaWarningGauges(qStats.WarnedCount, qStats.CriticalCount)
	}
	if draining, maint, err := s.dir.CountServersByDrainState(); err == nil {
		observability.SetClusterDrainGauges(draining, maint)
	}
	if blStats, err := s.dir.GetDNSBLMonitorStats(); err == nil {
		observability.SetDNSBLGauges(blStats.ListedIPs, blStats.AutoPausedIPs)
	}
	if cfgStats, err := s.dir.GetDeclarativeConfigStats(); err == nil {
		observability.SetConfigDriftGauge(cfgStats.LastDriftCount)
	}
	if obsRep, err := s.dir.GetDeliverabilityObservatory(directory.DeliverabilityFilter{Days: 7, AllScopes: true}); err == nil {
		observability.SetDeliverabilityGauges(obsRep.TLS.PQCSharePct, obsRep.PolicyFailPct, obsRep.Bounces.HardBouncePct)
	}
}

func (s *Server) clusterHAMetricFamilies() []*dto.MetricFamily {
	var fams []*dto.MetricFamily
	if pending, err := s.dir.CountPendingUndoSends(); err == nil {
		fams = append(fams, observability.BuildGaugeFamily(
			"hermex_undo_send_pending",
			"Current number of queued delayed Undo Send messages in MariaDB.",
			[]observability.GaugeSample{{Labels: map[string]string{"scope": "cluster"}, Value: float64(pending)}},
		))
	}
	views, _, err := s.buildClusterHealthViews()
	if err != nil || len(views) == 0 {
		return fams
	}
	stateSamples := make([]observability.GaugeSample, 0, len(views))
	latSamples := make([]observability.GaugeSample, 0, len(views))
	for i := range views {
		v := views[i]
		nid := strconv.Itoa(v.NodeID)
		stateSamples = append(stateSamples, observability.GaugeSample{
			Labels: map[string]string{"node_id": nid, "state": v.State},
			Value:  circuitStateNumeric(v.State),
		})
		latSamples = append(latSamples, observability.GaugeSample{
			Labels: map[string]string{"node_id": nid},
			Value:  float64(v.LastLatencyMS),
		})
	}
	fams = append(fams,
		observability.BuildGaugeFamily("hermex_cluster_node_circuit_state", "Backend pod circuit state (0=healthy, 1=degraded, 2=half_open, 3=open).", stateSamples),
		observability.BuildGaugeFamily("hermex_cluster_node_probe_latency_ms", "Most recent inter-pod health probe latency in milliseconds.", latSamples),
	)
	return fams
}

func circuitStateNumeric(state string) float64 {
	switch state {
	case cluster.HealthDegraded:
		return 1
	case cluster.HealthHalfOpen:
		return 2
	case cluster.HealthOpen:
		return 3
	default:
		return 0
	}
}

func (s *Server) dagMetricFamilies() []*dto.MetricFamily {
	copies, err := s.dir.ListDAGCopies(directory.DAGCopyFilter{})
	if err != nil {
		return nil
	}
	type bucket struct {
		role   string
		status string
	}
	counts := make(map[bucket]int)
	maxLag := 0
	for i := range copies {
		c := copies[i]
		counts[bucket{role: c.Role, status: c.CopyStatus}]++
		if c.Role == directory.DAGRolePassive && c.LagSeconds > maxLag {
			maxLag = c.LagSeconds
		}
	}
	samples := make([]observability.GaugeSample, 0, len(counts))
	for k, v := range counts {
		samples = append(samples, observability.GaugeSample{
			Labels: map[string]string{"role": k.role, "status": k.status},
			Value:  float64(v),
		})
	}
	var fams []*dto.MetricFamily
	if len(samples) > 0 {
		fams = append(fams, observability.BuildGaugeFamily("hermex_dag_copies_total", "Count of DAG replicated store copies grouped by role and status.", samples))
	}
	fams = append(fams, observability.BuildGaugeFamily(
		"hermex_dag_max_lag_seconds",
		"Maximum replication lag in seconds across all passive DAG store copies.",
		[]observability.GaugeSample{{Labels: map[string]string{"scope": "cluster"}, Value: float64(maxLag)}},
	))
	return fams
}

func backupGaugeFamilies(st directory.BackupStats) []*dto.MetricFamily {
	statusOK := 0.0
	if st.LastFinishedStatus == "succeeded" || st.LastFinishedStatus == "pruned" || st.LastFinishedStatus == "" {
		statusOK = 1.0
	}
	drillOK := 0.0
	if st.LastDrillStatus == "passed" || st.LastDrillStatus == "" {
		drillOK = 1.0
	}
	return []*dto.MetricFamily{
		observability.BuildGaugeFamily("hermex_backup_targets_enabled", "Number of enabled backup storage targets.",
			[]observability.GaugeSample{{Value: float64(st.TargetsEnabled)}}),
		observability.BuildGaugeFamily("hermex_backup_policies_enabled", "Number of enabled scheduled backup policies.",
			[]observability.GaugeSample{{Value: float64(st.PoliciesEnabled)}}),
		observability.BuildGaugeFamily("hermex_backup_last_success_timestamp_seconds", "Unix timestamp of the latest successful backup run.",
			[]observability.GaugeSample{{Value: float64(st.LastSuccessAt)}}),
		observability.BuildGaugeFamily("hermex_backup_last_status", "Outcome of the latest finished backup run (1=succeeded, 0=failed).",
			[]observability.GaugeSample{{Value: statusOK}}),
		observability.BuildGaugeFamily("hermex_backup_last_size_bytes", "Artifact size in bytes of the latest successful backup run.",
			[]observability.GaugeSample{{Value: float64(st.LastSuccessSizeBytes)}}),
		observability.BuildGaugeFamily("hermex_backup_drill_last_timestamp_seconds", "Unix timestamp of the latest finished backup restore drill.",
			[]observability.GaugeSample{{Value: float64(st.LastDrillAt)}}),
		observability.BuildGaugeFamily("hermex_backup_drill_last_status", "Outcome of the latest finished backup restore drill (1=passed, 0=failed).",
			[]observability.GaugeSample{{Value: drillOK}}),
		observability.BuildGaugeFamily("hermex_backup_drill_last_duration_seconds", "Duration in seconds of the latest finished backup restore drill.",
			[]observability.GaugeSample{{Value: float64(st.LastDrillDurationMs) / 1000.0}}),
	}
}

func (s *Server) healthGaugeFamilies(ctx context.Context) []*dto.MetricFamily {
	rep, err := s.probeClusterHealth(ctx)
	if err != nil || len(rep.Flat) == 0 {
		return nil
	}
	upSamples := make([]observability.GaugeSample, 0, len(rep.Flat))
	latSamples := make([]observability.GaugeSample, 0, len(rep.Flat))
	for _, item := range rep.Flat {
		svc := item.Name
		nid := s.nodeID
		if item.NodeID > 0 {
			nid = item.NodeID
		}
		upVal := 0.0
		if item.Status == "Up" {
			upVal = 1.0
		}
		upSamples = append(upSamples, observability.GaugeSample{
			Labels: map[string]string{
				"service": svc,
				"node_id": strconv.Itoa(nid),
				"status":  strings.ToLower(item.Status),
			},
			Value: upVal,
		})
		latSamples = append(latSamples, observability.GaugeSample{
			Labels: map[string]string{
				"service": svc,
				"node_id": strconv.Itoa(nid),
			},
			Value: float64(item.LatencyMS) / 1000.0,
		})
	}
	return []*dto.MetricFamily{
		observability.BuildGaugeFamily("hermex_daemon_up", "Health probe status per daemon (1 = Up, 0 = Degraded or Down).", upSamples),
		observability.BuildGaugeFamily("hermex_daemon_health_latency_seconds", "Latency of the most recent daemon /healthz probe in seconds.", latSamples),
	}
}

func (s *Server) queueGaugeFamilies() []*dto.MetricFamily {
	if s.mailq == nil {
		return nil
	}
	st, err := s.mailq.Stats()
	if err != nil {
		return nil
	}
	return []*dto.MetricFamily{
		observability.BuildGaugeFamily(
			"hermex_relay_queue_messages",
			"Current number of messages in the outbound relay spool by state.",
			[]observability.GaugeSample{
				{Labels: map[string]string{"state": "pending"}, Value: float64(st.Pending)},
				{Labels: map[string]string{"state": "deferred"}, Value: float64(st.Deferred)},
				{Labels: map[string]string{"state": "interrupted"}, Value: float64(st.Interrupted)},
				{Labels: map[string]string{"state": "held"}, Value: float64(st.Held)},
				{Labels: map[string]string{"state": "total"}, Value: float64(st.Total)},
			},
		),
		observability.BuildGaugeFamily(
			"hermex_relay_queue_oldest_seconds",
			"Age of the oldest message currently waiting in the outbound relay queue in seconds.",
			[]observability.GaugeSample{
				{Labels: map[string]string{"node_id": strconv.Itoa(s.nodeID)}, Value: queueOldestAgeSeconds(st.OldestEnqueuedUnix)},
			},
		),
	}
}

func queueOldestAgeSeconds(oldestUnix int64) float64 {
	if oldestUnix <= 0 {
		return 0
	}
	age := time.Since(time.Unix(oldestUnix, 0)).Seconds()
	if age < 0 {
		return 0
	}
	return age
}

func tlsExpiryGaugeFamily(certs []directory.TLSCertInfo, now time.Time) *dto.MetricFamily {
	samples := make([]observability.GaugeSample, 0, len(certs))
	for _, c := range certs {
		name := c.Name
		if name == "" {
			name = "default"
		}
		sec := time.UnixMilli(c.NotAfter).Sub(now).Seconds()
		samples = append(samples, observability.GaugeSample{
			Labels: map[string]string{"name": name},
			Value:  sec,
		})
	}
	return observability.BuildGaugeFamily("hermex_tls_cert_expiry_seconds", "Seconds remaining until stored TLS certificate expiry.", samples)
}

func alertStateGaugeFamilies(rules []directory.AlertRule) []*dto.MetricFamily {
	firing := 0
	enabled := 0
	for _, r := range rules {
		if r.Enabled {
			enabled++
			if strings.EqualFold(r.State, "firing") {
				firing++
			}
		}
	}
	return []*dto.MetricFamily{
		observability.BuildGaugeFamily(
			"hermex_alert_rules_total",
			"Total configured threshold alert rules grouped by enabled status.",
			[]observability.GaugeSample{
				{Labels: map[string]string{"enabled": "true"}, Value: float64(enabled)},
				{Labels: map[string]string{"enabled": "false"}, Value: float64(len(rules) - enabled)},
			},
		),
		observability.BuildGaugeFamily(
			"hermex_alerts_firing",
			"Number of enabled alert rules currently in firing state.",
			[]observability.GaugeSample{
				{Labels: map[string]string{"scope": "cluster"}, Value: float64(firing)},
			},
		),
	}
}

func formatProbeSummary(down int, names []string) string {
	if down == 0 {
		return "all probed daemons healthy"
	}
	return fmt.Sprintf("%d daemon(s) degraded/down: %s", down, strings.Join(names, ", "))
}
