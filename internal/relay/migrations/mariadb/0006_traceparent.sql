-- W3C Trace Context propagation columns for MariaDB relay spools.

ALTER TABLE relay_messages
	ADD COLUMN IF NOT EXISTS traceparent VARCHAR(128) CHARACTER SET ascii NOT NULL DEFAULT '',
	ADD COLUMN IF NOT EXISTS tracestate VARCHAR(512) CHARACTER SET ascii NOT NULL DEFAULT '';
