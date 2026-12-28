-- W3C Trace Context propagation columns for SQLite relay spools.

ALTER TABLE messages ADD COLUMN traceparent TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN tracestate  TEXT NOT NULL DEFAULT '';
