# Dağıtık İzleme (`traceparent`)

hermEX, W3C Trace Context (`traceparent` ve `tracestate`) bağlamını iç SMTP/LMTP aktarımları, MariaDB giden relay kuyruğu, cluster HTTP teslimatı ve `podbridge` RPC/proxy çağrıları boyunca taşır.

## Wire Formatı ve Güven Sınırı

- Kimlik doğrulamalı iç hatlar (`LMTP`, `cluster` HTTP `/_internal/cluster/deliver`, `/_internal/cluster/quota-check` ve `podbridge`), standart W3C Trace Context v00 başlıklarını (`00-<trace-id>-<span-id>-<flags>`) taşır.
- Kimlik doğrulaması olmayan dış SMTP girişi, gelen `Traceparent` başlığını asla parent span olarak kabul etmez. hermEX bu başlıkları ileti header bloğundan siler, yeni bir root `trace_id` üretir ve geçerli dış değeri yalnız bilgi amaçlı span link ve `details_json.external_traceparent` alanında tutar.
- Giden relay worker'ları, dış MX sunucularına, partner connector'lara veya smart-host'lara ileti yazmadan önce `Traceparent` ve `Tracestate` başlıklarını siler; iç izleme topolojisi dışarı sızmaz.
- İç ve pod'lar arası teslimatlarda da posta kutusuna yazmadan önce `Traceparent` ve `Tracestate` başlıkları temizlenir.

## OTLP Export Kapalıyken Korelasyon

`observability_settings` içinde `otel_enabled` kapalı olsa bile `StartTraceSpan` ve `StartRootTraceSpan` bağlantılı W3C Trace Context kimlikleri (`trace_flags=00`) üretir. Böylece parent-child span grafiği MariaDB ve Admin Panel'de eksiksiz görünür; dış OTLP collector açıldığında ise sampling kararı bozulmaz.

`otel_enabled` etkin olduğunda `smtp.receive`, `lmtp.receive`, `mta.submit`, `relay.enqueue`, `relay.deliver`, `cluster.lmtp.deliver`, `cluster.http.deliver`, `cluster.deliver` ve `podbridge` span'leri aynı 32 karakterlik hex `trace_id` altında OTLP/HTTP collector'a aktarılır.

## Şema Değişiklikleri

- `message_traces` (`0185_message_trace_otel.sql`): `otel_trace_id`, `traceparent` ve `tracestate` kolonları ile `(otel_trace_id, recipient)` indeksi ekler.
- `message_trace_events`: `span_id` ve `parent_span_id` kolonlarını ekler.
- `relay_messages` (`0006_traceparent.sql`, MariaDB) ve `messages` (`0013_traceparent.sql`, SQLite): `traceparent` ve `tracestate` kolonlarını ekler.

## Admin Panel, REST, CLI ve MCP

- **Admin UI (`/admin/ui/message-trace`):** `otel_trace_id` ile filtreleme yapın ve herhangi bir izi açarak girintili span ağacı, node rozetleri, `span_id` / `parent_span_id` bağlantıları ve durum renkli çubuklardan oluşan sunucu taraflı waterfall grafiğini görün.
- **REST API:** `GET /admin/message-trace?otel_trace_id=<hex>` veya `?traceparent=<w3c-header>`. Hatalı `traceparent` değerleri fail-closed çalışır (sıfır kayıt döner). CSV dışa aktarımı `otel_trace_id` kolonunu içerir.
- **CLI:**

```bash
hermex-admin -config /etc/hermex/config.json message-trace --otel-trace-id=<32-hex> --json
hermex-admin -config /etc/hermex/config.json message-trace --traceparent=00-<32-hex>-<16-hex>-01
hermex-admin -config /etc/hermex/config.json show-message-trace <trace-id>
```

- **MCP:** `search_message_traces` aracı `otel_trace_id` ve `traceparent` parametrelerini kabul eder; `show_message_trace` çıktısı `otel_trace_id`, `traceparent`, `span_id` ve `parent_span_id` alanlarını döner.
