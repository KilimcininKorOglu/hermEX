package observability

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"hermex/internal/directory"
)

func TestMetricsExpositionAndDomainCardinality(t *testing.T) {
	InitService("mta", "1.2.3", "abc123")
	SetDomainLabelsEnabled(false)
	RecordSMTPMessage("accepted", "Example.COM")

	body := scrapeTestMetrics(t)
	if !strings.Contains(body, `hermex_build_info{commit="abc123",service="mta",version="1.2.3"} 1`) {
		t.Fatalf("missing build info in /metrics:\n%s", body)
	}
	if strings.Contains(body, "hermex_domain_mail_total") {
		t.Fatalf("domain label metric emitted when disabled:\n%s", body)
	}

	SetDomainLabelsEnabled(true)
	t.Cleanup(func() { SetDomainLabelsEnabled(false) })
	RecordMTADelivery("delivered", "Example.COM")
	RecordMTADelivery("delivered", "")

	bodyAfter := scrapeTestMetrics(t)
	if !strings.Contains(bodyAfter, `hermex_domain_mail_total{direction="local",domain="example.com",result="delivered"} 1`) {
		t.Fatalf("expected normalized domain label metric, got:\n%s", bodyAfter)
	}

	obs := NewTCPObserver("imap")
	obs.OnAccept()
	obs.OnRefuse()
	obs.OnClose()
	RecordAuthFailure("imap")
	RecordAuthLockout("imap")
	RecordAntispam("ham", "pass", "pass", "pass")
	RecordAVScan("clean")
	RecordMailboxFailure()
	RecordLogDropped("sql")
}

func scrapeTestMetrics(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	MetricsHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics HTTP status = %d, want 200", rec.Code)
	}
	return rec.Body.String()
}

func TestMergePrometheusStreamsAndGauges(t *testing.T) {
	stream1 := "# HELP sample_counter A sample counter.\n# TYPE sample_counter counter\nsample_counter{code=\"200\"} 3\n"
	stream2 := "# HELP sample_counter A sample counter.\n# TYPE sample_counter counter\nsample_counter{code=\"200\"} 5\n"
	extra := BuildGaugeFamily("hermex_daemon_up", "Whether a daemon health target is up.", []GaugeSample{
		{Labels: map[string]string{"target": "mta", "pod": "1"}, Value: 1},
	})

	out, err := MergePrometheusStreams([]NamedStream{
		{Service: "mta", NodeID: 1, Body: []byte(stream1)},
		{Service: "imap", NodeID: 2, Body: []byte(stream2)},
	}, []*dto.MetricFamily{extra})
	if err != nil {
		t.Fatalf("MergePrometheusStreams failed: %v", err)
	}
	text := string(out)
	if strings.Count(text, "# TYPE sample_counter counter") != 1 {
		t.Fatalf("expected deduplicated TYPE header, got:\n%s", text)
	}
	if !strings.Contains(text, `service="mta",node_id="1"`) || !strings.Contains(text, `service="imap",node_id="2"`) {
		t.Fatalf("expected injected service and node_id labels, got:\n%s", text)
	}
	if !strings.Contains(text, `hermex_daemon_up{pod="1",target="mta"} 1`) {
		t.Fatalf("expected extra gauge family, got:\n%s", text)
	}
}

func TestOTLPTracingPropagationAndSSRF(t *testing.T) {
	var hits atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	mgr := NewTracerManager()
	defer shutdownMgrForTest(t, mgr)

	// SSRF blocked when OTELAllowInternal is false.
	badCfg := directory.DefaultObservabilitySettings()
	badCfg.OTELEnabled = true
	badCfg.OTELEndpoint = collector.URL + "/v1/traces"
	badCfg.OTELAllowInternal = false
	if err := mgr.Apply(context.Background(), "gateway", badCfg); err == nil {
		t.Fatal("expected SSRF rejection for loopback OTLP endpoint without allow_internal")
	}
	if mgr.Active() {
		t.Fatal("tracer must remain inactive after SSRF refusal")
	}

	goodCfg := badCfg
	goodCfg.OTELAllowInternal = true
	goodCfg.OTELSampleRate = 1.0
	if err := TestOTLP(context.Background(), "gateway", goodCfg); err != nil {
		t.Fatalf("TestOTLP failed: %v", err)
	}
	if hits.Load() < 1 {
		t.Fatalf("expected OTLP collector hit >= 1, got %d", hits.Load())
	}

	if err := mgr.Apply(context.Background(), "gateway", goodCfg); err != nil {
		t.Fatalf("mgr.Apply failed: %v", err)
	}
	verifyW3CMiddlewareTrace(t)
}

func shutdownMgrForTest(t *testing.T, mgr *TracerManager) {
	t.Helper()
	if err := mgr.Shutdown(context.Background()); err != nil {
		t.Errorf("shutdown tracer: %v", err)
	}
}

func verifyW3CMiddlewareTrace(t *testing.T) {
	t.Helper()
	const inboundTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const inboundHeader = "00-" + inboundTraceID + "-00f067aa0ba902b7-01"
	var seenTrace string
	next := HTTPMiddleware("gateway", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTrace = TraceIDFromContext(r.Context())
		w.WriteHeader(http.StatusCreated)
	}))
	req := httptest.NewRequest(http.MethodGet, "/ews/exchange.asmx", nil)
	req.Header.Set("traceparent", inboundHeader)
	rec := httptest.NewRecorder()
	next.ServeHTTP(rec, req)

	if seenTrace != inboundTraceID {
		t.Fatalf("extracted trace_id = %q, want %q", seenTrace, inboundTraceID)
	}
	if rec.Header().Get("X-Trace-Id") != inboundTraceID {
		t.Fatalf("X-Trace-Id response header = %q, want %q", rec.Header().Get("X-Trace-Id"), inboundTraceID)
	}
}

func TestAlertThresholdDispatchCooldownAndSignatures(t *testing.T) {
	if !CompareThreshold(10, "gte", 10) || CompareThreshold(9, "gt", 9) || !CompareThreshold(3, "lt", 5) {
		t.Fatal("CompareThreshold produced unexpected result")
	}
	if err := ValidateTargetConfig(directory.AlertTarget{Kind: "webhook", URL: "http://169.254.169.254/latest/meta-data"}); err == nil {
		t.Fatal("expected metadata IP SSRF refusal")
	}
	if _, err := ParseOTLPHeaders("Host: evil.com"); err == nil {
		t.Fatal("expected forbidden Host header refusal")
	}

	var mu sync.Mutex
	var gotEvents []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, rerr := io.ReadAll(r.Body)
		if rerr != nil {
			t.Errorf("read webhook body: %v", rerr)
		}
		verifyWebhookHMACHeader(t, "secret-xyz", r.Header, raw)
		mu.Lock()
		gotEvents = append(gotEvents, r.Header.Get("X-Hermex-Event"))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	runAlertEvaluationCycle(t, srv.URL, &mu, &gotEvents)
	verifySlackDiscordAndEmailPayloads(t)
}

func verifyWebhookHMACHeader(t *testing.T, secret string, h http.Header, body []byte) {
	t.Helper()
	ts, err := strconv.ParseInt(h.Get("X-Hermex-Timestamp"), 10, 64)
	if err != nil {
		t.Fatalf("missing timestamp header: %v", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	if _, werr := mac.Write([]byte(strconv.FormatInt(ts, 10) + "." + string(body))); werr != nil {
		t.Fatal(werr)
	}
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if h.Get("X-Hermex-Signature-256") != wantSig {
		t.Fatalf("signature = %q, want %q", h.Get("X-Hermex-Signature-256"), wantSig)
	}
}

func runAlertEvaluationCycle(t *testing.T, url string, mu *sync.Mutex, gotEvents *[]string) {
	t.Helper()
	target := directory.AlertTarget{ID: 1, Name: "Hook", Kind: "webhook", Enabled: true, URL: url, Secret: "secret-xyz", AllowInternal: true}
	rule := directory.AlertRule{ID: 7, Name: "Queue High", Metric: MetricMailqTotal, Operator: "gte", Threshold: 5, CooldownSeconds: 900, Severity: "critical", Enabled: true, NotifyResolved: true, State: "ok", TargetIDs: []int64{1}}
	val := 8.0
	deps := EvalDeps{
		Rules:   []directory.AlertRule{rule},
		Targets: map[int64]directory.AlertTarget{1: target},
		MeasureMetric: func(_ context.Context, _ string, _ int) (MetricSample, error) {
			return MetricSample{Value: val, Summary: "sample"}, nil
		},
		UpdateState: func(_ int64, st string, lv float64, _ string, _, fs, ln int64) error {
			rule.State, rule.LastValue, rule.FiringSince, rule.LastNotifiedAt = st, lv, fs, ln
			return nil
		},
		InsertEvent: func(ev directory.AlertEvent) (int64, error) { return 1, nil },
	}
	assertEvalPass(t, &deps, &rule, 1, 1, 0)
	assertEvalPass(t, &deps, &rule, 0, 1, 0)
	val = 1.0
	rule.TargetIDs = nil
	assertEvalPass(t, &deps, &rule, 0, 0, 1)
	assertRecordedEvents(t, mu, gotEvents, []string{"alert.firing", "alert.resolved"})
}

func assertEvalPass(t *testing.T, deps *EvalDeps, rule *directory.AlertRule, wantNotified, wantFiring, wantResolved int) {
	t.Helper()
	deps.Rules = []directory.AlertRule{*rule}
	rep, err := EvaluateRules(context.Background(), *deps)
	if err != nil {
		t.Fatalf("EvaluateRules error: %v", err)
	}
	if rep.Notified != wantNotified || rep.Firing != wantFiring || rep.Resolved != wantResolved {
		t.Fatalf("eval report = %+v, want notified=%d firing=%d resolved=%d", rep, wantNotified, wantFiring, wantResolved)
	}
}

func assertRecordedEvents(t *testing.T, mu *sync.Mutex, got *[]string, want []string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != len(want) {
		t.Fatalf("webhook events = %v, want %v", *got, want)
	}
	for i := range want {
		if (*got)[i] != want[i] {
			t.Fatalf("webhook events = %v, want %v", *got, want)
		}
	}
}

func verifySlackDiscordAndEmailPayloads(t *testing.T) {
	t.Helper()
	p := AlertPayload{Event: "alert.firing", Status: "firing", RuleName: "Daemon Down", Metric: MetricDaemonDown, Operator: "gte", Value: 1, Threshold: 1, Severity: "critical", Summary: "mta down", OccurredAt: 1700000000}
	for _, kind := range []string{"alertmanager", "slack", "discord"} {
		b, err := encodeTargetPayload(kind, p)
		if err != nil || !json.Valid(b) {
			t.Fatalf("%s invalid payload: %v", kind, err)
		}
	}
	var sentTo, sentSubj string
	err := DispatchTarget(context.Background(), directory.AlertTarget{Kind: "email", EmailTo: "ops@example.test"}, p, func(_ context.Context, to, subj, _ string) error {
		sentTo, sentSubj = to, subj
		return nil
	})
	if err != nil || sentTo != "ops@example.test" || !strings.Contains(sentSubj, "Daemon Down") {
		t.Fatalf("email dispatch failed: to=%q subj=%q err=%v", sentTo, sentSubj, err)
	}
}

func TestHTTPMiddlewarePreservesHijacker(t *testing.T) {
	ts := httptest.NewServer(HTTPMiddleware("jmap", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() {
			if cErr := conn.Close(); cErr != nil {
				t.Logf("close conn: %v", cErr)
			}
		}()
		if _, wErr := rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n"); wErr == nil {
			if fErr := rw.Flush(); fErr != nil {
				t.Logf("flush: %v", fErr)
			}
		}
	})))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/jmap/ws")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cErr := resp.Body.Close(); cErr != nil {
			t.Logf("close body: %v", cErr)
		}
	}()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
}
