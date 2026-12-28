# Distributed Tracing (`traceparent`)

hermEX propagates W3C Trace Context (`traceparent` and `tracestate`) across internal SMTP/LMTP hops, the MariaDB outbound relay spool, cluster HTTP delivery, and `podbridge` RPC/proxy calls.

## Wire Format and Trust Boundary

- Internal authenticated hops (`LMTP`, `cluster` HTTP `/_internal/cluster/deliver`, `/_internal/cluster/quota-check`, and `podbridge`) propagate standard W3C Trace Context v00 headers (`00-<trace-id>-<span-id>-<flags>`).
- Unauthenticated external SMTP intake never trusts an inbound `Traceparent` header as a parent span. hermEX strips `Traceparent` and `Tracestate` from the message header block, starts a new root `trace_id`, and records any valid external header only as an informational span link and `details_json.external_traceparent` attribute.
- Outbound relay workers strip `Traceparent` and `Tracestate` headers before writing messages to external MX servers, partner connectors, or smart-hosts so internal trace topology is never leaked.
- Authenticated local and inter-pod hops also strip `Traceparent` and `Tracestate` before final mailbox storage.

## Correlation When OTLP Export Is Disabled

When `otel_enabled` is `false` in `observability_settings`, `StartTraceSpan` and `StartRootTraceSpan` still synthesize connected W3C Trace Context IDs (`trace_flags=00`) so parent-child graphs stay complete in MariaDB and the Admin Panel without forcing downstream sampling when an external OTLP collector is later enabled.

When `otel_enabled` is `true`, spans emitted by `smtp.receive`, `lmtp.receive`, `mta.submit`, `relay.enqueue`, `relay.deliver`, `cluster.lmtp.deliver`, `cluster.http.deliver`, `cluster.deliver`, and `podbridge` export under the same 32-hex `trace_id` to your OTLP/HTTP collector.

## Schema Changes

- `message_traces` (`0185_message_trace_otel.sql`): adds `otel_trace_id`, `traceparent`, and `tracestate`, indexed by `(otel_trace_id, recipient)`.
- `message_trace_events`: adds `span_id` and `parent_span_id`.
- `relay_messages` (`0006_traceparent.sql`, MariaDB) and `messages` (`0013_traceparent.sql`, SQLite): add `traceparent` and `tracestate`.

## Admin Panel, REST, CLI, and MCP

- **Admin UI (`/admin/ui/message-trace`):** Filter by `otel_trace_id` and open any trace to view the server-rendered distributed waterfall graph with indentation, node badges, `span_id` / `parent_span_id` links, and status-colored bars across light, dark, and high-contrast themes.
- **REST API:** `GET /admin/message-trace?otel_trace_id=<hex>` or `?traceparent=<w3c-header>`. Malformed `traceparent` values fail closed (return zero matches). CSV export includes `otel_trace_id`.
- **CLI:**

```bash
hermex-admin -config /etc/hermex/config.json message-trace --otel-trace-id=<32-hex> --json
hermex-admin -config /etc/hermex/config.json message-trace --traceparent=00-<32-hex>-<16-hex>-01
hermex-admin -config /etc/hermex/config.json show-message-trace <trace-id>
```

- **MCP:** `search_message_traces` accepts `otel_trace_id` and `traceparent`; `show_message_trace` returns `otel_trace_id`, `traceparent`, `span_id`, and `parent_span_id` fields.
