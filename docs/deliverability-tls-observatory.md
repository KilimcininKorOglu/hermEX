---
id: deliverability-tls-observatory
title: Post-Quantum Hybrid TLS (X25519MLKEM768) & Deliverability Observatory
sidebar_label: Deliverability & TLS Observatory
description: Monitor X25519MLKEM768 post-quantum TLS adoption, TLS versions, DANE/MTA-STS policy outcomes, RFC 3463 bounce classes, and egress IP warmup health.
keywords: [X25519MLKEM768, post-quantum TLS, deliverability, observatory, DANE, MTA-STS, RFC 3463]
---

# Post-Quantum Hybrid TLS & Deliverability Observatory

hermEX negotiates the post-quantum hybrid key exchange **`X25519MLKEM768`** ahead of classical `X25519` and `P-256` across TLS 1.3 listeners (`config.TLSConfig`, `tlscert.Provider`, `tlscert.ACMEProvider`) and outbound SMTP relay connections. Classical TLS 1.2 clients continue to negotiate `X25519` or `P-256` seamlessly.

## Runtime PQC Toggle

Operators can toggle `pqc_enabled` live without restarting listeners (default `true`):

- **Admin UI:** System -> TLS certificates -> **Enable post-quantum hybrid TLS (X25519MLKEM768)**.
- **REST API:** `PUT /admin/tls/settings` with `{"pqc_enabled": true}` (or `false`).
- **CLI:** `hermex-admin -config /etc/hermex/config.json set-tls-mode manual --pqc=true` (or `acme`).
- **MCP:** `set_tls_mode` / `set_tls_acme` with `pqc_enabled`.

Listeners poll `tls_settings` automatically (15s on gateway/provider listeners, 60s on outbound relay worker).

## Deliverability & TLS Observatory

Every TLS handshake across `https`, `smtp`, `submission`, `relay`, `imap`, `pop3`, and `sieve` is recorded in Prometheus (`hermex_tls_handshakes_total`) and asynchronously flushed every 15 seconds into MariaDB (`tls_observatory_daily`, 90-day retention).

The observatory combines:

- **TLS version & key-exchange breakdown:** `TLS 1.3`, `TLS 1.2`, `X25519MLKEM768` share percentage, daily trend.
- **DANE TLSA & MTA-STS policy outcomes:** Aggregated from `tlsrpt_report_policies` (RFC 8460 / RFC 8461 / RFC 7672).
- **Bounce & deferral classification (RFC 3463):** `invalid_recipient`, `mailbox_full`, `policy_reputation`, `tls_security`, `content_size`, `network_transient`, `other_permanent`, `other_transient`.
- **Egress IP warmup health (system admins only):** Active warmup day, daily cap, sent today, error rate, and DNSBL status.

### Surfaces & RBAC

- **Admin UI:** `/admin/ui/deliverability-observatory` (Mail flow -> Deliverability & TLS).
- **REST API:** `GET /admin/deliverability/observatory?days=7&domain_id=&direction=&protocol=`
  - System admins see cluster-wide data plus egress IP warmup health.
  - Domain admins see only authorized domains; cross-domain `domain_id` returns HTTP `403`, and warmup IP inventory is omitted.
- **CLI:** `hermex-admin -config /etc/hermex/config.json deliverability-observatory [--days=1|7|30|90] [--domain-id=ID] [--direction=...] [--protocol=...]`
- **MCP:** `show_deliverability_observatory`

### Prometheus Metrics & Alerts

- `hermex_tls_handshakes_total{direction,protocol,version,curve,policy,outcome}`
- `hermex_deliverability_bounces_total{category,kind}`
- `hermex_tls_pqc_share_pct`
- `hermex_tls_policy_failure_rate_pct` (alert metric: `tls_policy_failure_rate_pct`)
- `hermex_deliverability_hard_bounce_rate_pct` (alert metric: `bounce_hard_rate_pct`)
