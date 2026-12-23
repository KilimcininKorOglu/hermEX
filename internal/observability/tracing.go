package observability

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"hermex/internal/authlimit"
	"hermex/internal/buildinfo"
	"hermex/internal/directory"
	"hermex/internal/ipdefense"
	"hermex/internal/logging"
	"hermex/internal/ssrfguard"
)

// SettingsSource supplies live observability settings from the directory DB.
type SettingsSource interface {
	GetObservabilitySettings() (directory.ObservabilitySettings, error)
}

var (
	propagatorOnce sync.Once
	globalTracer   = NewTracerManager()
)

func initPropagator() {
	propagatorOnce.Do(func() {
		otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		))
	})
}

// TracerManager hot-reloads the global OpenTelemetry TracerProvider when
// directory observability_settings change, without daemon restart.
type TracerManager struct {
	mu       sync.Mutex
	lastHash string
	provider *sdktrace.TracerProvider
	active   atomic.Bool
}

// NewTracerManager creates an uninitialized TracerManager with noop tracing active.
func NewTracerManager() *TracerManager {
	initPropagator()
	return &TracerManager{}
}

// Active reports whether OpenTelemetry tracing is currently enabled.
func (m *TracerManager) Active() bool {
	return m.active.Load()
}

// Apply updates the active TracerProvider to match cfg when its effective config changes.
func (m *TracerManager) Apply(ctx context.Context, service string, cfg directory.ObservabilitySettings) error {
	initPropagator()
	SetDomainLabelsEnabled(cfg.MetricsDomainLabels)

	if !cfg.OTELEnabled || strings.TrimSpace(cfg.OTELEndpoint) == "" {
		return m.disable(ctx)
	}
	if err := ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal); err != nil {
		return err
	}
	fp := configFingerprint(service, cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if fp == m.lastHash && m.provider != nil {
		return nil
	}
	tp, err := buildTracerProvider(ctx, service, cfg)
	if err != nil {
		return err
	}
	old := m.provider
	m.provider = tp
	m.lastHash = fp
	m.active.Store(true)
	otel.SetTracerProvider(tp)
	if old != nil {
		shutdownProvider(ctx, old)
	}
	return nil
}

func (m *TracerManager) disable(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.provider == nil && !m.active.Load() {
		return nil
	}
	old := m.provider
	m.provider = nil
	m.lastHash = ""
	m.active.Store(false)
	otel.SetTracerProvider(noop.NewTracerProvider())
	if old != nil {
		return old.Shutdown(shutdownCtx(ctx))
	}
	return nil
}

// Shutdown flushes and tears down any active TracerProvider.
func (m *TracerManager) Shutdown(ctx context.Context) error {
	return m.disable(ctx)
}

func shutdownCtx(parent context.Context) context.Context {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ctx
}

func shutdownProvider(parent context.Context, tp *sdktrace.TracerProvider) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	if err := tp.Shutdown(ctx); err != nil {
		return
	}
}

func configFingerprint(service string, cfg directory.ObservabilitySettings) string {
	raw := fmt.Sprintf("%s|%v|%s|%s|%.6f|%s|%v|%v",
		service, cfg.OTELEnabled, cfg.OTELEndpoint, cfg.OTELHeaders,
		cfg.OTELSampleRate, cfg.OTELServicePrefix, cfg.OTELInsecure, cfg.OTELAllowInternal)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func buildTracerProvider(ctx context.Context, service string, cfg directory.ObservabilitySettings) (*sdktrace.TracerProvider, error) {
	headers, err := ParseOTLPHeaders(cfg.OTELHeaders)
	if err != nil {
		return nil, err
	}
	opts := []otlptracehttp.Option{
		otlptracehttp.WithEndpointURL(strings.TrimSpace(cfg.OTELEndpoint)),
		otlptracehttp.WithHTTPClient(ssrfguard.Client(cfg.OTELAllowInternal)),
	}
	if cfg.OTELInsecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if len(headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(headers))
	}
	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return nil, err
	}
	svcName := buildOTelServiceName(cfg.OTELServicePrefix, service)
	res := resource.NewSchemaless(
		attribute.String("service.name", svcName),
		attribute.String("service.version", buildinfo.Display()),
	)
	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(cfg.OTELSampleRate))
	return sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	), nil
}

func buildOTelServiceName(prefix, service string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "-")
	if p == "" {
		return service
	}
	return p + "-" + service
}

// ParseOTLPHeaders parses a JSON object or newline-delimited "Key: Value" header block.
func ParseOTLPHeaders(raw string) (map[string]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return nil, fmt.Errorf("observability: invalid headers JSON: %w", err)
		}
		return validateHeaderMap(m)
	}
	return parseLineHeaders(trimmed)
}

func parseLineHeaders(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("observability: malformed header line %q", line)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return validateHeaderMap(out)
}

func validateHeaderMap(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for k, v := range in {
		ck := strings.TrimSpace(k)
		cv := strings.TrimSpace(v)
		if err := validateHeaderKV(ck, cv); err != nil {
			return nil, err
		}
		out[ck] = cv
	}
	return out, nil
}

func validateHeaderKV(k, v string) error {
	if k == "" || containsControlChars(k) || containsControlChars(v) {
		return errors.New("observability: header contains invalid characters")
	}
	switch strings.ToLower(k) {
	case "host", "content-length", "transfer-encoding", "connection":
		return fmt.Errorf("observability: forbidden header %q", k)
	}
	return nil
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// TestOTLP sends one synchronous verification span to the configured OTLP/HTTP
// collector endpoint and waits for export confirmation.
func TestOTLP(ctx context.Context, service string, cfg directory.ObservabilitySettings) error {
	if strings.TrimSpace(cfg.OTELEndpoint) == "" {
		return errors.New("observability: otel_endpoint is required")
	}
	if err := ssrfguard.ValidateURL(cfg.OTELEndpoint, cfg.OTELAllowInternal); err != nil {
		return err
	}
	cfg.OTELSampleRate = 1.0
	tp, err := buildTracerProvider(ctx, service, cfg)
	if err != nil {
		return err
	}
	_, span := tp.Tracer("hermex/observability").Start(ctx, "hermex.otel.test")
	span.SetAttributes(attribute.Bool("hermex.otel.test", true))
	span.End()
	if err := tp.ForceFlush(ctx); err != nil {
		shutdownProvider(ctx, tp)
		return err
	}
	return tp.Shutdown(ctx)
}

// StartDaemon registers service identity on Prometheus metrics and starts the
// background observability settings polling loop when src is non-nil.
func StartDaemon(ctx context.Context, service string, src SettingsSource, logger *logging.Logger) func() {
	initPropagator()
	InitService(service, buildinfo.Display(), buildinfo.Revision())
	logging.SetDropObserver(RecordLogDropped)
	authlimit.SetGlobalObserver(func(sub string, locked bool) {
		RecordAuthFailure(sub)
		if locked {
			RecordAuthLockout(sub)
		}
	})
	authlimit.SetDefenseObserver(func(sub, addr, account string) {
		ipdefense.RecordFailure(directory.IPDefenseKindAuthFail, sub, addr, account)
	})
	ipdefense.SetObserver(RecordIPDefenseEvent)
	if src == nil {
		return func() {}
	}
	stopDefense := func() {}
	if store, ok := src.(ipdefense.Store); ok {
		stopDefense = ipdefense.StartDaemon(ctx, service, store, logger)
	}
	applySettingsOnce(ctx, service, src, logger)
	go runMaintenanceLoop(ctx, service, src, logger)
	stopFlush := func() {}
	if store, ok := src.(TLSObservatoryStore); ok {
		stopFlush = StartTLSObservatoryFlusher(ctx, store, logger)
	}
	return func() {
		stopDefense()
		stopFlush()
		if err := globalTracer.Shutdown(context.Background()); err != nil && logger != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Subsystem(service), Name: "observability.shutdown_fail", Err: err.Error()})
		}
	}
}

func applySettingsOnce(ctx context.Context, service string, src SettingsSource, logger *logging.Logger) {
	cfg, err := src.GetObservabilitySettings()
	if err != nil {
		if logger != nil {
			logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Subsystem(service), Name: "observability.settings_read_fail", Err: err.Error()})
		}
		return
	}
	if err := globalTracer.Apply(ctx, service, cfg); err != nil && logger != nil {
		logger.Emit(logging.Event{Level: logging.LevelWarn, Subsystem: logging.Subsystem(service), Name: "observability.otel_apply_fail", Err: err.Error()})
	}
}

func runMaintenanceLoop(ctx context.Context, service string, src SettingsSource, logger *logging.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			applySettingsOnce(ctx, service, src, logger)
		}
	}
}

// StartSpan starts an OpenTelemetry span from ctx when tracing is active.
func StartSpan(ctx context.Context, spanName string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	initPropagator()
	return otel.Tracer("hermex").Start(ctx, spanName, trace.WithAttributes(attrs...))
}

// EndSpan finishes span, recording err and error status when err is non-nil.
func EndSpan(span trace.Span, err error) {
	if span == nil {
		return
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	span.End()
}

// InjectHTTPHeaders injects W3C traceparent and tracestate headers from ctx into header.
func InjectHTTPHeaders(ctx context.Context, header http.Header) {
	if header == nil {
		return
	}
	initPropagator()
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(header))
}

// ExtractHTTPHeaders extracts W3C traceparent and tracestate headers from header into ctx.
func ExtractHTTPHeaders(ctx context.Context, header http.Header) context.Context {
	if header == nil {
		return ctx
	}
	initPropagator()
	return otel.GetTextMapPropagator().Extract(ctx, propagation.HeaderCarrier(header))
}

// TraceIDFromContext returns the active 32-char W3C trace ID or "".
func TraceIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.TraceID().String()
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusCaptureWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil && !w.wrote {
		w.status = http.StatusSwitchingProtocols
		w.wrote = true
	}
	return conn, rw, err
}

func (w *statusCaptureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// HTTPMiddleware instruments HTTP handlers with Prometheus latency/count/in-flight
// metrics and W3C Trace Context span extraction and recording.
func HTTPMiddleware(subsystem string, next http.Handler) http.Handler {
	initPropagator()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		IncHTTPInFlight(subsystem)
		defer DecHTTPInFlight(subsystem)

		ctx := ExtractHTTPHeaders(r.Context(), r.Header)
		ctx, span := StartSpan(ctx, "HTTP "+r.Method,
			attribute.String("http.request.method", r.Method),
			attribute.String("url.path", r.URL.Path),
			attribute.String("hermex.subsystem", subsystem),
		)
		defer span.End()

		if tid := TraceIDFromContext(ctx); tid != "" {
			w.Header().Set("X-Trace-Id", tid)
		}
		rec := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))

		RecordHTTPRequest(subsystem, r.Method, rec.status, time.Since(start))
		span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
		if rec.status >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(rec.status))
		}
	})
}
