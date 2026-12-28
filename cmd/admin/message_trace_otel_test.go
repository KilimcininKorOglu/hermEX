package main

import "testing"

func TestParseMessageTraceOTelFlags(t *testing.T) {
	const otelID = "9bf92f3577b34da6a3ce929d0e0e4736"
	opts, err := parseMessageTraceListArgs([]string{"--otel-trace-id=" + otelID, "--json"})
	if err != nil || !opts.asJSON || opts.filter.OTelTraceID != otelID {
		t.Fatalf("parse --otel-trace-id failed: opts=%+v err=%v", opts, err)
	}
	tpOpts, err := parseMessageTraceListArgs([]string{"--traceparent=00-" + otelID + "-90f067aa0ba902b7-01"})
	if err != nil || tpOpts.filter.OTelTraceID != otelID {
		t.Fatalf("parse --traceparent failed: opts=%+v err=%v", tpOpts, err)
	}
	if _, badErr := parseMessageTraceListArgs([]string{"--traceparent=not-valid"}); badErr == nil {
		t.Fatal("expected error for malformed --traceparent")
	}
}
