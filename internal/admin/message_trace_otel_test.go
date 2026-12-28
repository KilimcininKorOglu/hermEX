package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
)

func TestMessageTraceOTelFilterWaterfallAndCSV(t *testing.T) {
	env := newMessageTraceIntegrationEnv(t)
	sess, csrf := adminLoginAs(t, env.ts, "sys@tracea.test", "StrongPass123!")
	if csrf == "" {
		t.Fatal("missing CSRF token")
	}

	const otelID = "8bf92f3577b34da6a3ce929d0e0e4736"
	const rootSID = "80f067aa0ba902b7"
	const handoffSID = "81f067aa0ba902b7"
	const pod1SID = "82f067aa0ba902b7"
	const tp = "00-" + otelID + "-" + rootSID + "-00"
	now := time.Now().Unix()

	tid, err := env.dir.RecordMessageTrace(directory.MessageTrace{
		OTelTraceID: otelID,
		Traceparent: tp,
		MessageID:   "<wf@tracea.test>",
		Direction:   directory.TraceDirectionInbound,
		Source:      "smtp",
		Sender:      "ext@outside.test",
		Recipient:   "alice@tracea.test",
		Subject:     "Waterfall Trace",
		Status:      directory.TraceStatusReceived,
		StartedAt:   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	seedWaterfallEvents(t, env.dir, tid, rootSID, handoffSID, pod1SID, now)
	assertOTelAPIAndUI(t, env, sess, tid, otelID, tp, rootSID, handoffSID, pod1SID)
}

func seedWaterfallEvents(t *testing.T, dir *directory.SQLDirectory, tid, rootSID, handoffSID, pod1SID string, now int64) {
	t.Helper()
	events := []directory.MessageTraceEvent{
		{SpanID: rootSID, Stage: directory.TraceStageReceive, Status: directory.TraceStatusReceived, NodeID: 0, Summary: "received", OccurredAt: now},
		{SpanID: handoffSID, ParentSpanID: rootSID, Stage: directory.TraceStageClusterHandoff, Status: directory.TraceStatusRelayed, NodeID: 0, Summary: "lmtp handoff", OccurredAt: now + 1},
		{SpanID: pod1SID, ParentSpanID: handoffSID, Stage: directory.TraceStageDelivery, Status: directory.TraceStatusDelivered, NodeID: 1, Summary: "delivered on node 1", OccurredAt: now + 2},
	}
	for i := range events {
		if err := dir.AppendMessageTraceEvent(tid, events[i], directory.MessageTracePatch{}); err != nil {
			t.Fatal(err)
		}
	}
}

func assertOTelAPIAndUI(t *testing.T, env *msgTraceTestEnv, sess, tid, otelID, tp, rootSID, handoffSID, pod1SID string) {
	t.Helper()
	byOTel := wantBody(t, authedGET(t, env.ts, "/admin/message-trace?otel_trace_id="+otelID, sess), http.StatusOK, "filter otel_trace_id")
	if !strings.Contains(byOTel, tid) || strings.Contains(byOTel, env.traceBID) {
		t.Fatalf("otel_trace_id filter mismatch: %s", byOTel)
	}
	byTP := wantBody(t, authedGET(t, env.ts, "/admin/message-trace?traceparent="+url.QueryEscape(tp), sess), http.StatusOK, "filter traceparent")
	if !strings.Contains(byTP, tid) {
		t.Fatalf("traceparent filter missed %s: %s", tid, byTP)
	}
	badTP := wantBody(t, authedGET(t, env.ts, "/admin/message-trace?traceparent=bad-value", sess), http.StatusOK, "malformed traceparent fail closed")
	if !strings.Contains(badTP, `"traces":[]`) {
		t.Fatalf("malformed traceparent must return empty list, got %s", badTP)
	}
	csvBody := wantBody(t, authedGET(t, env.ts, "/admin/message-trace/export?format=csv&otel_trace_id="+otelID, sess), http.StatusOK, "csv otel")
	if !strings.Contains(csvBody, "otel_trace_id") || !strings.Contains(csvBody, otelID) {
		t.Fatalf("csv missing otel_trace_id: %s", csvBody)
	}
	detailHTML := wantBody(t, authedGET(t, env.ts, "/admin/ui/message-trace/"+tid, sess), http.StatusOK, "ui waterfall detail")
	for _, want := range []string{"trace-graph", otelID, tp, "trace-depth-0", "trace-depth-1", "trace-depth-2", rootSID, handoffSID, pod1SID} {
		if !strings.Contains(detailHTML, want) {
			t.Fatalf("UI waterfall missing %q:\n%s", want, detailHTML)
		}
	}
}
