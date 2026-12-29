package observability

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	for line := range strings.SplitSeq(raw, "\n") {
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

// SpanIDFromContext returns the active 16-char W3C span ID or "".
func SpanIDFromContext(ctx context.Context) string {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return ""
	}
	return sc.SpanID().String()
}

const (
	w3cTraceparentLen = 55
	maxTracestateLen  = 512
)

// ValidateTraceparent reports whether raw conforms strictly to W3C Trace Context v00.
func ValidateTraceparent(raw string) bool {
	_, _, _, ok := ParseTraceparent(raw)
	return ok
}

// ParseTraceparent parses a strict W3C Trace Context v00 header value.
func ParseTraceparent(raw string) (traceID, spanID string, flags byte, ok bool) {
	if !hasTraceparentShape(raw) {
		return "", "", 0, false
	}
	tid, sid, fl := raw[3:35], raw[36:52], raw[53:55]
	if !validTraceparentIDs(tid, sid, fl) {
		return "", "", 0, false
	}
	flagBytes, err := hex.DecodeString(fl)
	if err != nil || len(flagBytes) != 1 {
		return "", "", 0, false
	}
	return tid, sid, flagBytes[0], true
}

func hasTraceparentShape(raw string) bool {
	return len(raw) == w3cTraceparentLen && raw[2] == '-' && raw[35] == '-' && raw[52] == '-' && raw[0:2] == "00"
}

func validTraceparentIDs(tid, sid, fl string) bool {
	if !isLowerHex(tid) || !isLowerHex(sid) || !isLowerHex(fl) {
		return false
	}
	return !isAllZero(tid) && !isAllZero(sid)
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isAllZero(s string) bool {
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

// ParseTraceparentTraceID returns the 32-char W3C trace ID from raw, or "" when invalid.
func ParseTraceparentTraceID(raw string) string {
	tid, _, _, ok := ParseTraceparent(raw)
	if !ok {
		return ""
	}
	return tid
}

// ParseTraceparentSpanID returns the 16-char W3C parent span ID from raw, or "" when invalid.
func ParseTraceparentSpanID(raw string) string {
	_, sid, _, ok := ParseTraceparent(raw)
	if !ok {
		return ""
	}
	return sid
}

// SanitizeTracestate strips control characters and bounds length to 512 bytes.
func SanitizeTracestate(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || containsControlChars(trimmed) {
		return ""
	}
	if len(trimmed) > maxTracestateLen {
		return ""
	}
	return trimmed
}

// FormatTraceContext returns the canonical W3C traceparent and sanitized tracestate
// from ctx, or empty strings when ctx carries no valid SpanContext.
func FormatTraceContext(ctx context.Context) (traceparent, tracestate string) {
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return "", ""
	}
	tp := fmt.Sprintf("00-%s-%s-%02x", sc.TraceID().String(), sc.SpanID().String(), byte(sc.TraceFlags()))
	ts := SanitizeTracestate(sc.TraceState().String())
	return tp, ts
}

// ExtractTraceContext extracts valid W3C traceparent and tracestate values into ctx.
// Invalid or malformed values are ignored without modifying ctx.
func ExtractTraceContext(ctx context.Context, traceparent, tracestate string) context.Context {
	if !ValidateTraceparent(traceparent) {
		return ctx
	}
	carrier := propagation.MapCarrier{"traceparent": traceparent}
	if ts := SanitizeTracestate(tracestate); ts != "" {
		carrier["tracestate"] = ts
	}
	initPropagator()
	return otel.GetTextMapPropagator().Extract(ctx, carrier)
}

func randomSpanContext(parent trace.SpanContext) trace.SpanContext {
	var tid trace.TraceID
	var sid trace.SpanID
	var flags trace.TraceFlags
	var ts trace.TraceState
	if parent.IsValid() {
		tid = parent.TraceID()
		flags = parent.TraceFlags()
		ts = parent.TraceState()
	} else if _, err := rand.Read(tid[:]); err != nil || tid == (trace.TraceID{}) {
		return trace.SpanContext{}
	}
	if _, err := rand.Read(sid[:]); err != nil || sid == (trace.SpanID{}) {
		return trace.SpanContext{}
	}
	return trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: flags,
		TraceState: ts,
		Remote:     true,
	})
}

// StartTraceSpan starts a child span from ctx and ensures ctx carries a valid W3C
// Trace Context even when OTLP export is inactive (noop provider), without forcing
// downstream sampling.
func StartTraceSpan(ctx context.Context, spanName string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	parent := trace.SpanContextFromContext(ctx)
	spanCtx, span := StartSpan(ctx, spanName, attrs...)
	spanSC := span.SpanContext()
	if spanSC.IsValid() && (!parent.IsValid() || spanSC.SpanID() != parent.SpanID()) {
		return spanCtx, span
	}
	if syn := randomSpanContext(parent); syn.IsValid() {
		spanCtx = trace.ContextWithRemoteSpanContext(spanCtx, syn)
	}
	return spanCtx, span
}

// StartRootTraceSpan always begins a fresh root trace ID regardless of any parent
// context in ctx. When externalTraceparent is a valid W3C traceparent, it is attached
// only as an informative span link and attribute (never trusted as parent).
func StartRootTraceSpan(ctx context.Context, spanName, externalTraceparent string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	initPropagator()
	base := trace.ContextWithSpanContext(ctx, trace.SpanContext{})
	opts := []trace.SpanStartOption{trace.WithNewRoot(), trace.WithAttributes(attrs...)}
	if ValidateTraceparent(externalTraceparent) {
		extCtx := ExtractTraceContext(context.Background(), externalTraceparent, "")
		extSC := trace.SpanContextFromContext(extCtx)
		if extSC.IsValid() {
			opts = append(opts, trace.WithLinks(trace.Link{SpanContext: extSC}))
			opts = append(opts, trace.WithAttributes(attribute.String("hermex.external_traceparent", externalTraceparent)))
		}
	}
	spanCtx, span := otel.Tracer("hermex").Start(base, spanName, opts...)
	if span.SpanContext().IsValid() {
		return spanCtx, span
	}
	if syn := randomSpanContext(trace.SpanContext{}); syn.IsValid() {
		spanCtx = trace.ContextWithRemoteSpanContext(spanCtx, syn)
	}
	return spanCtx, span
}

// ExtractMessageTraceHeaders reads Traceparent and Tracestate from the RFC 5322
// header block of raw, stopping at the first empty line.
func ExtractMessageTraceHeaders(raw []byte) (traceparent, tracestate string) {
	hdrEnd := findHeaderBlockEnd(raw)
	for _, line := range splitUnfoldedHeaders(raw[:hdrEnd]) {
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(name))
		clean := strings.TrimSpace(val)
		if key == "traceparent" && traceparent == "" && ValidateTraceparent(clean) {
			traceparent = clean
		} else if key == "tracestate" && tracestate == "" {
			tracestate = SanitizeTracestate(clean)
		}
	}
	return traceparent, tracestate
}

// StripMessageTraceHeaders removes Traceparent and Tracestate header lines from
// the RFC 5322 header block of raw while preserving the message body byte-for-byte.
func StripMessageTraceHeaders(raw []byte) []byte {
	hdrEnd := findHeaderBlockEnd(raw)
	if hdrEnd == 0 {
		return raw
	}
	hdr := raw[:hdrEnd]
	out := make([]byte, 0, len(raw))
	skipCont := false
	modified := false
	for len(hdr) > 0 {
		line, rest := nextHeaderLine(hdr)
		hdr = rest
		if isTraceHeaderLine(line) {
			skipCont = true
			modified = true
			continue
		}
		if skipCont && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			modified = true
			continue
		}
		skipCont = false
		out = append(out, line...)
	}
	if !modified {
		return raw
	}
	return append(out, raw[hdrEnd:]...)
}

// SetMessageTraceHeaders replaces any Traceparent/Tracestate headers in raw with
// the validated traceparent and optional sanitized tracestate values.
func SetMessageTraceHeaders(raw []byte, traceparent, tracestate string) []byte {
	if !ValidateTraceparent(traceparent) {
		return raw
	}
	cleaned := StripMessageTraceHeaders(raw)
	prefix := "Traceparent: " + traceparent + "\r\n"
	if ts := SanitizeTracestate(tracestate); ts != "" {
		prefix += "Tracestate: " + ts + "\r\n"
	}
	out := make([]byte, 0, len(prefix)+len(cleaned))
	out = append(out, prefix...)
	return append(out, cleaned...)
}

func findHeaderBlockEnd(raw []byte) int {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return idx + 2
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return idx + 1
	}
	return len(raw)
}

func nextHeaderLine(hdr []byte) (line string, rest []byte) {
	idx := bytes.IndexByte(hdr, '\n')
	if idx < 0 {
		return string(hdr), nil
	}
	return string(hdr[:idx+1]), hdr[idx+1:]
}

func isTraceHeaderLine(line string) bool {
	lower := strings.ToLower(line)
	return strings.HasPrefix(lower, "traceparent:") || strings.HasPrefix(lower, "tracestate:")
}

func splitUnfoldedHeaders(hdr []byte) []string {
	var out []string
	cur := ""
	for len(hdr) > 0 {
		line, rest := nextHeaderLine(hdr)
		hdr = rest
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if (strings.HasPrefix(trimmed, " ") || strings.HasPrefix(trimmed, "\t")) && cur != "" {
			cur += " " + strings.TrimSpace(trimmed)
			continue
		}
		if cur != "" {
			out = append(out, cur)
		}
		cur = trimmed
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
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
