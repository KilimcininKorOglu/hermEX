-- W3C Trace Context (traceparent/tracestate) correlation columns for end-to-end
-- distributed tracing across SMTP, relay spool, cluster hops, and podbridge.

ALTER TABLE message_traces
	ADD COLUMN IF NOT EXISTS otel_trace_id VARCHAR(32) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER trace_id,
	ADD COLUMN IF NOT EXISTS traceparent VARCHAR(128) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER otel_trace_id,
	ADD COLUMN IF NOT EXISTS tracestate VARCHAR(512) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER traceparent;

ALTER TABLE message_trace_events
	ADD COLUMN IF NOT EXISTS span_id VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER seq,
	ADD COLUMN IF NOT EXISTS parent_span_id VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT '' AFTER span_id;

CREATE INDEX IF NOT EXISTS idx_message_traces_otel_trace_id
	ON message_traces (otel_trace_id, recipient(191));
