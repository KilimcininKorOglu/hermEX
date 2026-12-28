package observability

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

func TestValidateAndParseTraceparent(t *testing.T) {
	valid := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	tid, sid, flags, ok := ParseTraceparent(valid)
	if !ok || tid != "4bf92f3577b34da6a3ce929d0e0e4736" || sid != "00f067aa0ba902b7" || flags != 1 {
		t.Fatalf("ParseTraceparent(valid) = (%q, %q, %d, %v)", tid, sid, flags, ok)
	}
	if ParseTraceparentTraceID(valid) != tid || ParseTraceparentSpanID(valid) != sid {
		t.Fatal("ParseTraceparentTraceID/SpanID mismatch")
	}
	assertInvalidTraceparents(t)
	assertTracestateSanitization(t)
}

func assertInvalidTraceparents(t *testing.T) {
	t.Helper()
	bad := []string{
		"",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nEvil: 1",
	}
	for _, in := range bad {
		if ValidateTraceparent(in) {
			t.Errorf("ValidateTraceparent(%q) = true, want false", in)
		}
	}
}

func assertTracestateSanitization(t *testing.T) {
	t.Helper()
	if SanitizeTracestate("vendor=ok\r\nInjected: 1") != "" {
		t.Fatal("SanitizeTracestate accepted control characters")
	}
	if SanitizeTracestate(strings.Repeat("a", maxTracestateLen+1)) != "" {
		t.Fatal("SanitizeTracestate accepted oversized value")
	}
	if got := SanitizeTracestate("  congo=t61rcWkgMzE "); got != "congo=t61rcWkgMzE" {
		t.Fatalf("SanitizeTracestate valid = %q", got)
	}
}

func TestStartTraceSpanAndRootTrustBoundary(t *testing.T) {
	const extTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	parentCtx := ExtractTraceContext(context.Background(), extTP, "congo=t61rcWkgMzE")
	childCtx, childSpan := StartTraceSpan(parentCtx, "relay.deliver")
	childSpan.End()
	if TraceIDFromContext(childCtx) != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("child trace_id = %q, want parent trace_id", TraceIDFromContext(childCtx))
	}
	if SpanIDFromContext(childCtx) == "" || SpanIDFromContext(childCtx) == "00f067aa0ba902b7" {
		t.Fatalf("child span_id must be fresh and non-empty, got %q", SpanIDFromContext(childCtx))
	}
	tp, ts := FormatTraceContext(childCtx)
	if !ValidateTraceparent(tp) || ts != "congo=t61rcWkgMzE" {
		t.Fatalf("FormatTraceContext = (%q, %q)", tp, ts)
	}

	rootCtx, rootSpan := StartRootTraceSpan(parentCtx, "smtp.receive", extTP)
	rootSpan.End()
	rootTID := TraceIDFromContext(rootCtx)
	if rootTID == "" || rootTID == "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("StartRootTraceSpan must ignore untrusted parent trace_id, got %q", rootTID)
	}
	if trace.SpanContextFromContext(rootCtx).TraceFlags().IsSampled() {
		t.Fatal("synthesized root span must not force downstream sampling")
	}
}

func TestMessageTraceHeaderExtractStripSet(t *testing.T) {
	const origTP = "00-11111111111111111111111111111111-2222222222222222-01"
	const nextTP = "00-33333333333333333333333333333333-4444444444444444-00"
	raw := []byte("From: a@example.test\r\n" +
		"Traceparent: " + origTP + "\r\n" +
		"Tracestate: foo=bar,\r\n\tbaz=qux\r\n" +
		"Subject: Hello\r\n\r\n" +
		"Body keeps Traceparent: literal text\r\n")

	tp, ts := ExtractMessageTraceHeaders(raw)
	if tp != origTP || ts != "foo=bar, baz=qux" {
		t.Fatalf("ExtractMessageTraceHeaders = (%q, %q)", tp, ts)
	}

	stripped := StripMessageTraceHeaders(raw)
	if bytes.Contains(stripped, []byte("Traceparent: "+origTP)) || bytes.Contains(stripped, []byte("Tracestate:")) {
		t.Fatalf("StripMessageTraceHeaders leaked headers: %q", stripped)
	}
	if !bytes.Contains(stripped, []byte("Body keeps Traceparent: literal text\r\n")) {
		t.Fatalf("StripMessageTraceHeaders mutated body: %q", stripped)
	}

	updated := SetMessageTraceHeaders(raw, nextTP, "k=v")
	gotTP, gotTS := ExtractMessageTraceHeaders(updated)
	if gotTP != nextTP || gotTS != "k=v" {
		t.Fatalf("SetMessageTraceHeaders round-trip = (%q, %q)", gotTP, gotTS)
	}
	if gotUnchanged := SetMessageTraceHeaders(raw, "invalid", ""); !bytes.Equal(gotUnchanged, raw) {
		t.Fatal("SetMessageTraceHeaders modified message on invalid traceparent")
	}
}
