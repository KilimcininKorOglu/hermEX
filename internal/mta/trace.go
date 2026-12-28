package mta

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"hermex/internal/antibec"
	"hermex/internal/directory"
	"hermex/internal/dlp"
	"hermex/internal/logging"
	"hermex/internal/mapi"
	"hermex/internal/observability"
	"hermex/internal/relay"
	"hermex/internal/transportrule"
)

const traceSettingsTTL = 30 * time.Second

// MessageTraceRecorder is the optional directory capability backing message traces.
type MessageTraceRecorder interface {
	RecordMessageTrace(directory.MessageTrace) (string, error)
	AppendMessageTraceEvent(traceID string, ev directory.MessageTraceEvent, patch directory.MessageTracePatch) error
	FindLatestMessageTraceID(messageID, recipient string) (string, bool, error)
	GetMessageTraceSettings() (directory.MessageTraceSettings, error)
}

type messageTraceConfig struct {
	rec           MessageTraceRecorder
	nodeID        int
	defaultSource string
	logger        *logging.Logger
	enabled       atomic.Bool
	checkedAt     atomic.Int64
}

var traceCtx atomic.Pointer[messageTraceConfig]

// EnableMessageTrace installs the package-level message trace recorder.
// Passing nil disables tracing cleanly.
func EnableMessageTrace(rec MessageTraceRecorder, nodeID int, defaultSource string, logger *logging.Logger) {
	if rec == nil {
		traceCtx.Store(nil)
		return
	}
	src := strings.ToLower(strings.TrimSpace(defaultSource))
	if src == "" {
		src = "smtp"
	}
	cfg := &messageTraceConfig{
		rec:           rec,
		nodeID:        nodeID,
		defaultSource: src,
		logger:        logger,
	}
	cfg.enabled.Store(true)
	traceCtx.Store(cfg)
}

func activeTraceConfig() *messageTraceConfig {
	cfg := traceCtx.Load()
	if cfg == nil {
		return nil
	}
	now := time.Now().Unix()
	last := cfg.checkedAt.Load()
	if last == 0 || now-last >= int64(traceSettingsTTL.Seconds()) {
		if cfg.checkedAt.CompareAndSwap(last, now) {
			if st, err := cfg.rec.GetMessageTraceSettings(); err == nil {
				cfg.enabled.Store(st.Enabled)
			} else if cfg.logger != nil {
				logging.SettingsReadFailed(cfg.logger, "mta", "message_trace_settings", "keeping previous trace state", err)
			}
		}
	}
	if !cfg.enabled.Load() {
		return nil
	}
	return cfg
}

func formatTraceTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}

type traceMsgMeta struct {
	msgID     string
	subject   string
	sizeBytes int64
}

func extractTraceMessageMeta(raw []byte) traceMsgMeta {
	out := traceMsgMeta{sizeBytes: int64(len(raw))}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out
	}
	out.msgID = strings.TrimSpace(msg.Header.Get("Message-ID"))
	rawSubj := msg.Header.Get("Subject")
	if dec, dErr := (&mime.WordDecoder{}).DecodeHeader(rawSubj); dErr == nil {
		out.subject = strings.TrimSpace(dec)
	} else {
		out.subject = strings.TrimSpace(rawSubj)
	}
	runes := []rune(out.subject)
	if len(runes) > 256 {
		out.subject = string(runes[:256])
	}
	return out
}

func encodeTraceDetails(fields map[string]any) string {
	if len(fields) == 0 {
		return "{}"
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func (s *session) SetTLSState(st tls.ConnectionState) {
	s.tlsActive = st.Version != 0
	s.tlsPeerCerts = st.PeerCertificates
	s.tlsVersion = formatTraceTLSVersion(st.Version)
	if st.CipherSuite != 0 {
		s.tlsCipher = tls.CipherSuiteName(st.CipherSuite)
	}
	s.tlsCurve = observability.FormatTLSCurve(st.CurveID)
}

type otelTraceFinder interface {
	FindLatestMessageTraceByOTelID(otelTraceID, recipient string) (string, bool, error)
}

type traceSpanInfo struct {
	ctx            context.Context
	otelTraceID    string
	traceparent    string
	tracestate     string
	rootSpanID     string
	parentSpanID   string
	extTraceparent string
}

func (s *session) initSessionTraceContext(raw []byte) ([]byte, func()) {
	rawTP, rawTS := observability.ExtractMessageTraceHeaders(raw)
	cleaned := observability.StripMessageTraceHeaders(raw)
	var spanCtx context.Context
	var span trace.Span
	var parentSpanID, extTP string
	if (s.lmtp && s.lmtpAuthed) || s.authUser != "" {
		name := "smtp.submission"
		if s.lmtp && s.lmtpAuthed {
			name = "lmtp.receive"
		}
		parentCtx := observability.ExtractTraceContext(context.Background(), rawTP, rawTS)
		sCtx, sp := observability.StartTraceSpan(parentCtx, name)
		spanCtx, span = sCtx, sp
		parentSpanID = observability.ParseTraceparentSpanID(rawTP)
	} else {
		extTP = rawTP
		sCtx, sp := observability.StartRootTraceSpan(context.Background(), "smtp.receive", extTP)
		spanCtx, span = sCtx, sp
	}
	tp, ts := observability.FormatTraceContext(spanCtx)
	s.traceSpan = traceSpanInfo{
		ctx:            spanCtx,
		otelTraceID:    observability.TraceIDFromContext(spanCtx),
		traceparent:    tp,
		tracestate:     ts,
		rootSpanID:     observability.SpanIDFromContext(spanCtx),
		parentSpanID:   parentSpanID,
		extTraceparent: extTP,
	}
	return cleaned, func() { span.End() }
}

func findMessageTraceID(cfg *messageTraceConfig, otelTraceID, msgID, rcpt string) (string, bool) {
	if otelTraceID != "" {
		if finder, ok := cfg.rec.(otelTraceFinder); ok {
			if tid, found, err := finder.FindLatestMessageTraceByOTelID(otelTraceID, rcpt); err == nil && found {
				return tid, true
			}
		}
	}
	if msgID == "" {
		return "", false
	}
	tid, found, err := cfg.rec.FindLatestMessageTraceID(msgID, rcpt)
	if err != nil || !found {
		return "", false
	}
	return tid, true
}

func newChildSpanInfo(parent context.Context, name string, attrs ...attribute.KeyValue) (traceSpanInfo, func()) {
	if parent == nil {
		parent = context.Background()
	}
	parentSID := observability.SpanIDFromContext(parent)
	spanCtx, span := observability.StartTraceSpan(parent, name, attrs...)
	tp, ts := observability.FormatTraceContext(spanCtx)
	return traceSpanInfo{
		ctx:          spanCtx,
		otelTraceID:  observability.TraceIDFromContext(spanCtx),
		traceparent:  tp,
		tracestate:   ts,
		rootSpanID:   observability.SpanIDFromContext(spanCtx),
		parentSpanID: parentSID,
	}, func() { observability.EndSpan(span, nil) }
}

func (s *session) traceStart(raw []byte, received time.Time) {
	cfg := activeTraceConfig()
	if cfg == nil {
		return
	}
	rcpts, rcptMeta := s.collectSessionRecipients()
	if len(rcpts) == 0 {
		return
	}
	meta := extractTraceMessageMeta(raw)
	ipStr := ""
	if ip := clientIP(s.remoteAddr); ip != nil {
		ipStr = ip.String()
	}
	s.traceIDs = make(map[string]string, len(rcpts))
	src := sessionTraceSource(s.lmtp, s.authUser != "")
	details := map[string]any{"auth_user": s.authUser}
	if s.traceSpan.extTraceparent != "" {
		details["external_traceparent"] = s.traceSpan.extTraceparent
	}
	for i := range rcpts {
		rcpt := rcpts[i]
		tid := s.startOrReuseRecipientTrace(cfg, meta, rcpt, src, ipStr, rcptMeta[rcpt].localPath != "", details, received)
		if tid != "" {
			s.traceIDs[strings.ToLower(rcpt)] = tid
		}
	}
}

func sessionTraceSource(isLMTP, authed bool) string {
	if isLMTP {
		return "lmtp"
	}
	if authed {
		return "submission"
	}
	return "smtp"
}

func (s *session) startOrReuseRecipientTrace(cfg *messageTraceConfig, meta traceMsgMeta, rcpt, src, ipStr string, localBox bool, baseDetails map[string]any, received time.Time) string {
	if s.lmtp && s.lmtpAuthed && s.traceSpan.otelTraceID != "" {
		if existing, found := findMessageTraceID(cfg, s.traceSpan.otelTraceID, meta.msgID, rcpt); found {
			return existing
		}
	}
	details := map[string]any{"local_mailbox": localBox}
	for k, v := range baseDetails {
		details[k] = v
	}
	dir := traceDirection(s.accounts, s.authUser != "", rcpt)
	return recordStartTraceWithSpan(cfg, directory.MessageTrace{
		OTelTraceID: s.traceSpan.otelTraceID,
		Traceparent: s.traceSpan.traceparent,
		Tracestate:  s.traceSpan.tracestate,
		MessageID:   meta.msgID,
		Direction:   dir,
		Source:      src,
		Sender:      s.from,
		Recipient:   rcpt,
		Subject:     meta.subject,
		SizeBytes:   meta.sizeBytes,
		RemoteIP:    ipStr,
		TLSVersion:  s.tlsVersion,
		TLSCipher:   s.tlsCipher,
		TLSCurve:    s.tlsCurve,
		Status:      directory.TraceStatusReceived,
		StartedAt:   received.Unix(),
	}, "accepted SMTP DATA", details, s.traceSpan.rootSpanID, s.traceSpan.parentSpanID)
}

func traceDirection(accounts directory.Accounts, authed bool, rcpt string) string {
	if !authed {
		return directory.TraceDirectionInbound
	}
	if ext, err := isExternalDomain(accounts, rcpt); err == nil && ext {
		return directory.TraceDirectionOutbound
	}
	return directory.TraceDirectionInternal
}

func recordStartTraceWithSpan(cfg *messageTraceConfig, tr directory.MessageTrace, summary string, details map[string]any, spanID, parentSpanID string) string {
	tid, err := cfg.rec.RecordMessageTrace(tr)
	if err != nil {
		logTraceFail(cfg, "record", tr.Sender, err)
		return ""
	}
	ev := directory.MessageTraceEvent{
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Stage:        directory.TraceStageReceive,
		Status:       directory.TraceStatusReceived,
		NodeID:       cfg.nodeID,
		RemoteIP:     tr.RemoteIP,
		TLSVersion:   tr.TLSVersion,
		TLSCipher:    tr.TLSCipher,
		TLSCurve:     tr.TLSCurve,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(details),
		OccurredAt:   tr.StartedAt,
	}
	if aErr := cfg.rec.AppendMessageTraceEvent(tid, ev, directory.MessageTracePatch{}); aErr != nil {
		logTraceFail(cfg, "append_receive", tr.Sender, aErr)
	}
	return tid
}

func appendTraceMap(traceIDs map[string]string, recipients []string, ev directory.MessageTraceEvent, patch directory.MessageTracePatch) {
	cfg := activeTraceConfig()
	if cfg == nil || len(traceIDs) == 0 {
		return
	}
	ev.NodeID = cfg.nodeID
	if ev.DetailsJSON == "" {
		ev.DetailsJSON = "{}"
	}
	if len(recipients) == 0 {
		for _, tid := range traceIDs {
			appendOneTrace(cfg, tid, ev, patch)
		}
		return
	}
	for i := range recipients {
		if tid := traceIDs[strings.ToLower(strings.TrimSpace(recipients[i]))]; tid != "" {
			appendOneTrace(cfg, tid, ev, patch)
		}
	}
}

func appendOneTrace(cfg *messageTraceConfig, traceID string, ev directory.MessageTraceEvent, patch directory.MessageTracePatch) {
	if err := cfg.rec.AppendMessageTraceEvent(traceID, ev, patch); err != nil {
		logTraceFail(cfg, "append_"+ev.Stage, traceID, err)
	}
}

func logTraceFail(cfg *messageTraceConfig, op, target string, err error) {
	if cfg == nil || cfg.logger == nil || err == nil {
		return
	}
	cfg.logger.Emit(logging.Event{
		Level:     logging.LevelWarn,
		Subsystem: logging.MTA,
		Name:      "message_trace.fail",
		User:      target,
		Fields:    logging.Fields{"op": op},
		Err:       err.Error(),
	})
}

func (s *session) traceAV(dec avDecision, virusName string, when time.Time) {
	if len(s.traceIDs) == 0 {
		return
	}
	verdict := "clean"
	patch := directory.MessageTracePatch{AVVerdict: new(verdict)}
	summary := "antivirus scan clean"
	switch dec {
	case avTempFail:
		verdict = "error"
		patch.AVVerdict = new(verdict)
		patch.Status = new(directory.TraceStatusDeferred)
		summary = "antivirus scanner unavailable"
	case avHandled:
		verdict = "infected"
		patch.AVVerdict = new(verdict)
		patch.Status = new(directory.TraceStatusQuarantined)
		patch.StatusDetail = new("quarantined: " + virusName)
		summary = "virus detected and quarantined: " + virusName
	}
	appendTraceMap(s.traceIDs, nil, directory.MessageTraceEvent{
		ParentSpanID: s.traceSpan.rootSpanID,
		Stage:        directory.TraceStageAntivirus,
		Status:       verdict,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(map[string]any{"virus": virusName}),
		OccurredAt:   when.Unix(),
	}, patch)
}

func (s *session) traceAntispam(sc scoring, when time.Time) {
	if len(s.traceIDs) == 0 || !sc.scored {
		return
	}
	verdict := "ham"
	if sc.verdict.Spam {
		verdict = "spam"
	}
	patch := directory.MessageTracePatch{
		SpamScore:   new(sc.verdict.Score),
		SpamVerdict: new(verdict),
	}
	if sc.verdict.DMARCSMTPReject {
		patch.Status = new(directory.TraceStatusRejected)
		patch.StatusDetail = new("rejected by DMARC policy")
	}
	details := map[string]any{
		"score":   sc.verdict.Score,
		"spam":    sc.verdict.Spam,
		"spf":     string(sc.verdict.SPF),
		"dkim":    string(sc.verdict.DKIM),
		"dmarc":   string(sc.verdict.DMARC),
		"reasons": strings.Join(sc.verdict.Reasons, "; "),
	}
	appendTraceMap(s.traceIDs, nil, directory.MessageTraceEvent{
		ParentSpanID: s.traceSpan.rootSpanID,
		Stage:        directory.TraceStageAntispam,
		Status:       verdict,
		Summary:      fmt.Sprintf("score=%d spf=%s dkim=%s dmarc=%s", sc.verdict.Score, sc.verdict.SPF, sc.verdict.DKIM, sc.verdict.DMARC),
		DetailsJSON:  encodeTraceDetails(details),
		OccurredAt:   when.Unix(),
	}, patch)
}

func traceDLPResult(traceIDs map[string]string, res dlp.EvalResult, decision string, rcpts []string, when time.Time) {
	if len(traceIDs) == 0 || len(res.Matched) == 0 {
		return
	}
	names := make([]string, len(res.Matched))
	for i := range res.Matched {
		names[i] = res.Matched[i].Rule.Name
	}
	patch := directory.MessageTracePatch{}
	switch decision {
	case directory.DLPActionBlock:
		patch.Status = new(directory.TraceStatusRejected)
		patch.StatusDetail = new("blocked by DLP rule: " + names[0])
	case directory.DLPActionModerate:
		patch.Status = new(directory.TraceStatusModerated)
		patch.StatusDetail = new("held for moderation by DLP rule: " + names[0])
	}
	appendTraceMap(traceIDs, rcpts, directory.MessageTraceEvent{
		Stage:       directory.TraceStageDLP,
		Status:      decision,
		Summary:     fmt.Sprintf("matched %d DLP rule(s): %s", len(names), strings.Join(names, ", ")),
		DetailsJSON: encodeTraceDetails(map[string]any{"rules": names, "action": decision}),
		OccurredAt:  when.Unix(),
	}, patch)
}

func traceTransportOutcome(traceIDs map[string]string, res transportrule.EvalResult, when time.Time) {
	if len(traceIDs) == 0 {
		return
	}
	for i := range res.Blocked {
		b := res.Blocked[i]
		appendTraceMap(traceIDs, []string{b.Recipient}, directory.MessageTraceEvent{
			Stage:       directory.TraceStageTransportRule,
			Status:      directory.TraceStatusRejected,
			SMTPCode:    550,
			Summary:     fmt.Sprintf("blocked by rule %q: %s", b.RuleName, b.Reason),
			DetailsJSON: encodeTraceDetails(map[string]any{"rule": b.RuleName, "action": "block"}),
			OccurredAt:  when.Unix(),
		}, directory.MessageTracePatch{
			Status:       new(directory.TraceStatusRejected),
			StatusDetail: new("blocked by rule: " + b.RuleName),
		})
	}
	for i := range res.Dropped {
		d := res.Dropped[i]
		appendTraceMap(traceIDs, []string{d.Recipient}, directory.MessageTraceEvent{
			Stage:       directory.TraceStageTransportRule,
			Status:      directory.TraceStatusDropped,
			Summary:     fmt.Sprintf("dropped by rule %q", d.RuleName),
			DetailsJSON: encodeTraceDetails(map[string]any{"rule": d.RuleName, "action": "drop"}),
			OccurredAt:  when.Unix(),
		}, directory.MessageTracePatch{
			Status:       new(directory.TraceStatusDropped),
			StatusDetail: new("dropped by rule: " + d.RuleName),
		})
	}
	for i := range res.Moderated {
		m := res.Moderated[i]
		appendTraceMap(traceIDs, m.Recipients, directory.MessageTraceEvent{
			Stage:       directory.TraceStageModeration,
			Status:      "held",
			Summary:     fmt.Sprintf("held for moderation by rule %q", m.RuleName),
			DetailsJSON: encodeTraceDetails(map[string]any{"rule": m.RuleName}),
			OccurredAt:  when.Unix(),
		}, directory.MessageTracePatch{
			Status:       new(directory.TraceStatusModerated),
			StatusDetail: new("awaiting moderation: " + m.RuleName),
		})
	}
}

func attachRemoteItemTrace(items []DeliverItem, traceID, tp, ts string) {
	if len(items) == 0 {
		return
	}
	last := &items[len(items)-1]
	last.TraceID = traceID
	last.Traceparent = tp
	last.Tracestate = ts
}

func traceRemoteBatchOutcome(traceIDs map[string]string, parentSID string, batches map[int][]DeliverItem, err error, when time.Time) {
	if len(traceIDs) == 0 {
		return
	}
	for nodeID, items := range batches {
		for idx := range items {
			traceClusterHandoff(traceIDs, items[idx].Address, nodeID, "cluster", err, when, observability.ParseTraceparentSpanID(items[idx].Traceparent), parentSID)
		}
	}
}

func traceLocalDelivery(traceIDs map[string]string, rcpt string, folder int64, remoteNode int, err error, when time.Time) {
	traceLocalDeliveryWithSpan(traceIDs, rcpt, folder, remoteNode, err, when, "", "")
}

func traceLocalDeliveryWithSpan(traceIDs map[string]string, rcpt string, folder int64, remoteNode int, err error, when time.Time, spanID, parentSpanID string) {
	if len(traceIDs) == 0 {
		return
	}
	folderName := "Inbox"
	if folder == int64(mapi.PrivateFIDJunk) {
		folderName = "Junk"
	}
	st := directory.TraceStatusDelivered
	summary := fmt.Sprintf("delivered to %s", folderName)
	patch := directory.MessageTracePatch{Status: new(directory.TraceStatusDelivered), StatusDetail: new(summary)}
	if err != nil {
		st = directory.TraceStatusDeferred
		summary = "local delivery deferred"
		patch = directory.MessageTracePatch{Status: new(directory.TraceStatusDeferred), StatusDetail: new(err.Error())}
	}
	appendTraceMap(traceIDs, []string{rcpt}, directory.MessageTraceEvent{
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Stage:        directory.TraceStageDelivery,
		Status:       st,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(map[string]any{"folder": folderName, "remote_node": remoteNode}),
		OccurredAt:   when.Unix(),
	}, patch)
}

func traceClusterHandoff(traceIDs map[string]string, rcpt string, targetNode int, transport string, err error, when time.Time, spanID, parentSpanID string) {
	if len(traceIDs) == 0 {
		return
	}
	st := directory.TraceStatusRelayed
	summary := fmt.Sprintf("handed off to node %d via %s", targetNode, transport)
	patch := directory.MessageTracePatch{}
	if err != nil {
		st = directory.TraceStatusDeferred
		summary = fmt.Sprintf("handoff to node %d via %s deferred", targetNode, transport)
		patch = directory.MessageTracePatch{Status: new(directory.TraceStatusDeferred), StatusDetail: new(err.Error())}
	}
	appendTraceMap(traceIDs, []string{rcpt}, directory.MessageTraceEvent{
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Stage:        directory.TraceStageClusterHandoff,
		Status:       st,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(map[string]any{"target_node": targetNode, "transport": transport}),
		OccurredAt:   when.Unix(),
	}, patch)
}

func traceClusterReceiveDelivery(traceID, otelTraceID, msgID, rcpt string, folder int64, err error, when time.Time, spanID, parentSpanID string) {
	cfg := activeTraceConfig()
	if cfg == nil {
		return
	}
	tid := traceID
	if tid == "" {
		foundID, ok := findMessageTraceID(cfg, otelTraceID, msgID, rcpt)
		if !ok {
			return
		}
		tid = foundID
	}
	folderName := "Inbox"
	if folder == int64(mapi.PrivateFIDJunk) {
		folderName = "Junk"
	}
	st := directory.TraceStatusDelivered
	summary := fmt.Sprintf("delivered to %s on node %d", folderName, cfg.nodeID)
	patch := directory.MessageTracePatch{Status: new(directory.TraceStatusDelivered), StatusDetail: new(summary)}
	if err != nil {
		st = directory.TraceStatusDeferred
		summary = fmt.Sprintf("delivery deferred on node %d", cfg.nodeID)
		patch = directory.MessageTracePatch{Status: new(directory.TraceStatusDeferred), StatusDetail: new(err.Error())}
	}
	appendOneTrace(cfg, tid, directory.MessageTraceEvent{
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Stage:        directory.TraceStageDelivery,
		Status:       st,
		NodeID:       cfg.nodeID,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(map[string]any{"folder": folderName, "node_id": cfg.nodeID}),
		OccurredAt:   when.Unix(),
	}, patch)
}

func traceRelayQueuedWithSpan(traceIDs map[string]string, rcpts []string, requireTLS, forward bool, err error, when time.Time, spanID, parentSpanID string) {
	if len(traceIDs) == 0 || len(rcpts) == 0 {
		return
	}
	st := "queued"
	summary := "queued for outbound relay"
	patch := directory.MessageTracePatch{}
	if err != nil {
		st = directory.TraceStatusDeferred
		summary = "relay enqueue failed"
		patch.Status = new(directory.TraceStatusDeferred)
		patch.StatusDetail = new(err.Error())
	} else {
		patch.Status = new(directory.TraceStatusRelayed)
	}
	appendTraceMap(traceIDs, rcpts, directory.MessageTraceEvent{
		SpanID:       spanID,
		ParentSpanID: parentSpanID,
		Stage:        directory.TraceStageRelayQueue,
		Status:       st,
		Summary:      summary,
		DetailsJSON:  encodeTraceDetails(map[string]any{"require_tls": requireTLS, "forward": forward}),
		OccurredAt:   when.Unix(),
	}, patch)
}

func traceSubmissionStart(accounts directory.Accounts, from string, recipients []string, raw []byte, source string, received time.Time) map[string]string {
	return traceSubmissionStartWithSpan(accounts, from, recipients, raw, source, received, traceSpanInfo{})
}

func traceSubmissionStartWithSpan(accounts directory.Accounts, from string, recipients []string, raw []byte, source string, received time.Time, sp traceSpanInfo) map[string]string {
	cfg := activeTraceConfig()
	if cfg == nil || len(recipients) == 0 {
		return nil
	}
	if source == "" {
		source = cfg.defaultSource
	}
	meta := extractTraceMessageMeta(raw)
	out := make(map[string]string, len(recipients))
	for i := range recipients {
		rcpt := strings.ToLower(strings.TrimSpace(recipients[i]))
		if rcpt == "" {
			continue
		}
		dir := traceDirection(accounts, source != "fetchmail", rcpt)
		tid := recordStartTraceWithSpan(cfg, directory.MessageTrace{
			OTelTraceID: sp.otelTraceID,
			Traceparent: sp.traceparent,
			Tracestate:  sp.tracestate,
			MessageID:   meta.msgID,
			Direction:   dir,
			Source:      source,
			Sender:      from,
			Recipient:   rcpt,
			Subject:     meta.subject,
			SizeBytes:   meta.sizeBytes,
			Status:      directory.TraceStatusReceived,
			StartedAt:   received.Unix(),
		}, "accepted via "+source, map[string]any{"source": source}, sp.rootSpanID, sp.parentSpanID)
		if tid != "" {
			out[rcpt] = tid
		}
	}
	return out
}

func traceModerationDecision(raw []byte, recipients []string, decision, actor, reason string, when time.Time) {
	cfg := activeTraceConfig()
	if cfg == nil || len(raw) == 0 {
		return
	}
	meta := extractTraceMessageMeta(raw)
	if meta.msgID == "" {
		return
	}
	status := directory.TraceStatusModerated
	switch decision {
	case "approved":
		status = directory.TraceStatusReceived
	case "rejected", "expired":
		status = directory.TraceStatusRejected
	}
	patch := directory.MessageTracePatch{Status: new(status), StatusDetail: new(decision + ": " + reason)}
	ev := directory.MessageTraceEvent{
		Stage:       directory.TraceStageModeration,
		Status:      decision,
		NodeID:      cfg.nodeID,
		Summary:     fmt.Sprintf("moderation %s by %s", decision, actor),
		DetailsJSON: encodeTraceDetails(map[string]any{"actor": actor, "reason": reason}),
		OccurredAt:  when.Unix(),
	}
	for i := range recipients {
		tid, found, err := cfg.rec.FindLatestMessageTraceID(meta.msgID, recipients[i])
		if err != nil || !found {
			continue
		}
		appendOneTrace(cfg, tid, ev, patch)
	}
}

func traceDSNEmitted(traceIDs map[string]string, rcpt, kind, detail string, when time.Time) {
	if len(traceIDs) == 0 {
		return
	}
	stage := directory.TraceStageDSN
	patch := directory.MessageTracePatch{}
	if kind == "bounce" {
		stage = directory.TraceStageBounce
		patch.Status = new(directory.TraceStatusBounced)
		patch.StatusDetail = new(detail)
	}
	appendTraceMap(traceIDs, []string{rcpt}, directory.MessageTraceEvent{
		Stage:       stage,
		Status:      kind,
		Summary:     detail,
		DetailsJSON: encodeTraceDetails(map[string]any{"dsn_kind": kind}),
		OccurredAt:  when.Unix(),
	}, patch)
}

// RecordRelayTraceEvent records an asynchronous outbound relay attempt onto the matching trace.
func RecordRelayTraceEvent(tr relay.AttemptTrace) {
	cfg := activeTraceConfig()
	if cfg == nil {
		return
	}
	meta := extractTraceMessageMeta(tr.Item.Body)
	otelTraceID := tr.TraceID
	if otelTraceID == "" {
		otelTraceID = observability.ParseTraceparentTraceID(tr.Item.Traceparent)
	}
	tid, found := findMessageTraceID(cfg, otelTraceID, meta.msgID, tr.Item.Recipient)
	if !found {
		return
	}
	patch := relayTracePatch(tr)
	bounceCat := ""
	if tr.Status == directory.TraceStatusBounced || tr.Status == directory.TraceStatusRejected || tr.Status == directory.TraceStatusDeferred {
		bounceCat = directory.ClassifyBounce(tr.SMTPCode, tr.Summary)
		patch.BounceCategory = new(bounceCat)
		observability.RecordDeliverabilityBounce(bounceCat, tr.Status)
	}
	ev := directory.MessageTraceEvent{
		SpanID:         tr.SpanID,
		ParentSpanID:   tr.ParentSpanID,
		Stage:          tr.Stage,
		Status:         tr.Status,
		NodeID:         cfg.nodeID,
		RemoteHost:     tr.RemoteHost,
		RemoteIP:       tr.RemoteIP,
		EgressIP:       tr.EgressIP,
		TLSVersion:     tr.TLSVersion,
		TLSCipher:      tr.TLSCipher,
		TLSCurve:       tr.TLSCurve,
		TLSPolicy:      tr.TLSPolicy,
		SMTPCode:       tr.SMTPCode,
		BounceCategory: bounceCat,
		Summary:        tr.Summary,
		DetailsJSON:    encodeTraceDetails(map[string]any{"attempts": tr.Item.Attempts + 1, "recipient_id": tr.Item.RecipientID}),
		OccurredAt:     tr.OccurredAt.Unix(),
	}
	appendOneTrace(cfg, tid, ev, patch)
}

func relayTracePatch(tr relay.AttemptTrace) directory.MessageTracePatch {
	p := directory.MessageTracePatch{
		Status:       new(tr.Status),
		StatusDetail: new(tr.Summary),
	}
	if tr.TLSVersion != "" {
		p.TLSVersion = new(tr.TLSVersion)
	}
	if tr.TLSCipher != "" {
		p.TLSCipher = new(tr.TLSCipher)
	}
	if tr.TLSCurve != "" {
		p.TLSCurve = new(tr.TLSCurve)
	}
	return p
}

func traceAntiBEC(traceIDs map[string]string, rcpt string, res antibec.EvalResult, quarID int64, when time.Time) {
	if len(traceIDs) == 0 || (!res.StampExternal && !res.BECMatched) {
		return
	}
	status := "external"
	summary := "external sender tagged"
	patch := directory.MessageTracePatch{}
	if res.BECMatched {
		status = res.Action
		summary = res.MatchType + ": " + res.Reason
		patch = becTracePatch(res, quarID)
	}
	appendTraceMap(traceIDs, []string{rcpt}, directory.MessageTraceEvent{
		Stage:       directory.TraceStageAntiBEC,
		Status:      status,
		Summary:     summary,
		DetailsJSON: encodeTraceDetails(map[string]any{"external": res.IsExternal, "match_type": res.MatchType, "target": res.MatchedTarget, "action": res.Action, "quarantine_id": quarID}),
		OccurredAt:  when.Unix(),
	}, patch)
}

func becTracePatch(res antibec.EvalResult, quarID int64) directory.MessageTracePatch {
	switch res.Action {
	case directory.AntiBECActionReject:
		return directory.MessageTracePatch{Status: new(directory.TraceStatusRejected), StatusDetail: new("rejected by Anti-BEC: " + res.MatchType)}
	case directory.AntiBECActionQuarantine:
		return directory.MessageTracePatch{Status: new(directory.TraceStatusQuarantined), StatusDetail: new(fmt.Sprintf("BEC quarantined #%d: %s", quarID, res.MatchType))}
	default:
		return directory.MessageTracePatch{}
	}
}
