package directory

import (
	"testing"
	"time"
)

func TestMessageTraceOTelColumnsAndFilter(t *testing.T) {
	d, domA, domB := seedMessageTraceDir(t)
	if domA == 0 || domB == 0 {
		t.Fatalf("invalid domains: domA=%d domB=%d", domA, domB)
	}
	now := time.Now().Unix()
	const otelA = "4bf92f3577b34da6a3ce929d0e0e4736"
	const tpA = "00-" + otelA + "-00f067aa0ba902b7-00"
	const otelB = "11111111111111111111111111111111"

	tidA, err := d.RecordMessageTrace(MessageTrace{
		OTelTraceID: otelA,
		Traceparent: tpA,
		Tracestate:  "k=v",
		MessageID:   "<otel-a@trace-a.test>",
		Direction:   TraceDirectionInbound,
		Source:      "smtp",
		Sender:      "ext@outside.test",
		Recipient:   "alice@trace-a.test",
		StartedAt:   now,
	})
	if err != nil || tidA == "" {
		t.Fatalf("RecordMessageTrace A: tid=%q err=%v", tidA, err)
	}
	if _, err := d.RecordMessageTrace(MessageTrace{
		OTelTraceID: otelB,
		MessageID:   "<otel-b@trace-b.test>",
		Direction:   TraceDirectionInbound,
		Source:      "smtp",
		Sender:      "ext@outside.test",
		Recipient:   "bob@trace-b.test",
		StartedAt:   now,
	}); err != nil {
		t.Fatalf("RecordMessageTrace B: %v", err)
	}
	if err := d.AppendMessageTraceEvent(tidA, MessageTraceEvent{
		SpanID:       "00f067aa0ba902b7",
		ParentSpanID: "aaaaaaaaaaaaaaaa",
		Stage:        TraceStageClusterHandoff,
		Status:       TraceStatusRelayed,
		NodeID:       0,
		Summary:      "handed off to node 1",
		OccurredAt:   now + 1,
	}, MessageTracePatch{}); err != nil {
		t.Fatalf("AppendMessageTraceEvent: %v", err)
	}

	assertOTelTraceRoundTrip(t, d, tidA, otelA, tpA)
}

func assertOTelTraceRoundTrip(t *testing.T, d *SQLDirectory, tidA, otelA, tpA string) {
	t.Helper()
	assertOTelLookupAndDetail(t, d, tidA, otelA, tpA)
	assertOTelListFilters(t, d, tidA, otelA)
}

func assertOTelLookupAndDetail(t *testing.T, d *SQLDirectory, tidA, otelA, tpA string) {
	t.Helper()
	assertOTelIDLookup(t, d, tidA, otelA)
	assertOTelDetailFields(t, d, tidA, otelA, tpA)
}

func assertOTelIDLookup(t *testing.T, d *SQLDirectory, tidA, otelA string) {
	t.Helper()
	gotID, found, err := d.FindLatestMessageTraceByOTelID(otelA, "alice@trace-a.test")
	if err != nil || !found || gotID != tidA {
		t.Fatalf("FindLatestMessageTraceByOTelID = (%q, %v, %v), want %q", gotID, found, err, tidA)
	}
	emptyID, emptyOK, eErr := d.FindLatestMessageTraceByOTelID("", "alice@trace-a.test")
	if eErr != nil || emptyOK || emptyID != "" {
		t.Fatalf("empty otel trace id must not match: %q %v %v", emptyID, emptyOK, eErr)
	}
}

func assertOTelDetailFields(t *testing.T, d *SQLDirectory, tidA, otelA, tpA string) {
	t.Helper()
	det, ok, gErr := d.GetMessageTrace(tidA)
	if gErr != nil || !ok {
		t.Fatalf("GetMessageTrace failed: ok=%v err=%v", ok, gErr)
	}
	if det.Trace.OTelTraceID != otelA || det.Trace.Traceparent != tpA || det.Trace.Tracestate != "k=v" {
		t.Fatalf("unexpected OTel trace summary: %+v", det.Trace)
	}
	if len(det.Events) != 1 || det.Events[0].SpanID != "00f067aa0ba902b7" || det.Events[0].ParentSpanID != "aaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected OTel event spans: %+v", det.Events)
	}
}

func assertOTelListFilters(t *testing.T, d *SQLDirectory, tidA, otelA string) {
	t.Helper()
	filtered, total, lErr := d.ListMessageTraces(MessageTraceFilter{AllScopes: true, OTelTraceID: otelA})
	if lErr != nil || total != 1 || len(filtered) != 1 || filtered[0].TraceID != tidA {
		t.Fatalf("OTelTraceID filter mismatch: total=%d items=%+v err=%v", total, filtered, lErr)
	}
	miss, missTotal, mErr := d.ListMessageTraces(MessageTraceFilter{AllScopes: true, OTelTraceID: "__invalid__"})
	if mErr != nil || missTotal != 0 || len(miss) != 0 {
		t.Fatalf("malformed OTelTraceID filter must return empty: total=%d len=%d err=%v", missTotal, len(miss), mErr)
	}
}
