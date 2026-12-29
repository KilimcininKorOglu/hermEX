---
id: outbound-tls-reporting
title: Outbound SMTP TLS Reporting (RFC 8460)
sidebar_label: Outbound TLS-RPT
sidebar_position: 43
description: Aggregate outbound SMTP, MTA-STS, and DANE session results per UTC day, deliver RFC 8460 JSON reports, and manage reporting live from Admin Panel, CLI, and MCP.
keywords: [hermEX TLS-RPT, RFC 8460, outbound TLS reporting, MTA-STS, DANE, _smtp._tls]
---

# Outbound SMTP TLS Reporting (RFC 8460)

hermEX collects outbound SMTP, MTA-STS, and DANE TLS outcomes during relay delivery and dispatches one daily aggregate report per recipient domain that publishes an `_smtp._tls.<domain>` policy. Outbound reporting defaults to enabled and can be toggled dynamically without restarting the MTA.

## Collection and Delivery Pipeline

- **Recorded outcomes:** `internal/relay/worker.go` records outcomes under `relay_tlsrpt_counters` (MariaDB) with `policy-type` values `tlsa` (DANE), `sts` (MTA-STS enforce and testing), or `no-policy-found` (opportunistic TLS). Plaintext deliveries without `STARTTLS` record `starttls-not-supported` under the active policy type, including `no-policy-found`.
- **Daily UTC pass:** Once per UTC day under the `directory.LockRelayDrain` cluster guard, the relay worker aggregates the previous UTC day's counters per recipient domain, resolves `_smtp._tls.<domain>`, and sends up to 10 distinct `rua=` destinations (`maxReportTargets = 10`).
- **Transports:**
  - `https:` targets receive an `application/tlsrpt+gzip` POST through the SSRF-guarded HTTP client (`ssrfguard.Client(false)`), blocking private/loopback targets and redirects.
  - `mailto:` targets are queued through the relay spool from `tlsrpt-noreply@<hostname>` with filename `<submitter>!<policy-domain>!<start>!<end>.json.gz`.
- **Idempotency and retention:** Each attempted `(report_day, policy_domain)` pair is recorded in `relay_tlsrpt_reports_sent` so restarts never duplicate a day's dispatch. Counters and sent markers older than 7 days are pruned daily even when sending is turned off.

## Admin Panel, CLI, and MCP Parity

System administrators manage outbound TLS-RPT reporting in **Admin Panel -> Reports -> Sending TLS-RPT reports**. The MTA polls `tlsrpt_report_settings` every minute, applying changes without a restart.

| Surface  | Command / Endpoint                          | Purpose                                                       |
|----------|---------------------------------------------|---------------------------------------------------------------|
| Admin UI | `POST /admin/ui/reports/tlsrpt-sending`     | Toggle `enabled` (`1` = on, omitted = off; system admin only) |
| CLI      | `hermex-admin set-tlsrpt-sending [on\|off]` | Inspect or update outbound TLS-RPT reporting                  |
| CLI      | `hermex-admin show-system-settings`         | Includes `tlsrpt_sending`                                     |
| MCP      | `set_tlsrpt_sending`                        | Merge `{ "enabled": true\|false }`                            |
| MCP      | `show_system_settings`                      | Includes `tlsrpt_sending`                                     |

A fresh database has no `tlsrpt_report_settings` row and defaults to `enabled: true` to preserve prior behavior. When reporting is turned off, new outbound TLS outcomes stop being counted and daily dispatches are skipped while expired rows continue to be pruned.
