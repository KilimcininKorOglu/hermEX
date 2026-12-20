---
id: dnsbl-reputation-monitor
title: DNSBL / RBL & Sender IP Reputation Monitor
sidebar_label: DNSBL Reputation Monitor
description: Monitor outbound egress, server, and manual gateway IPs against DNSBL zones (RFC 5782), auto-pause listed egress IPs safely, and send immediate alerts.
keywords: [DNSBL, RBL, IP reputation, egress pool, auto-pause, RFC 5782, RFC 6471]
---

# DNSBL / RBL & Sender IP Reputation Monitor

hermEX periodically checks outbound egress pool IPs, public server hostname A/AAAA addresses, and manually configured gateway/NAT IPs against RFC 5782 DNSBL zones. When a listing reaches the configured threshold, hermEX automatically pauses the affected egress IP across all MTA pods (with optional last-active-IP protection), emits signed webhooks, updates Prometheus metrics, and sends immediate notifications to configured alert targets.

## Architecture & Safety Guarantees

- **RFC 5782 Reverse Lookups**: Supports IPv4 reversed octets (§2.1) and IPv6 32-nibble reversed lookups (§2.4), accepting only `127.0.0.0/8` A responses and recording TXT reason strings.
- **RFC 5782 Health Validation**: When `verify_rfc5782` is enabled, each scan verifies that `127.0.0.2` returns a listing and `127.0.0.1` does not (§5). Wildcard or dead zones are marked `unhealthy` and skipped so they never trigger false-positive pauses.
- **Query-Blocked Filtering**: Resolver-policy error codes (`127.255.255.252`, `127.255.255.254`, `127.255.255.255`, `127.0.1.255`) are classified as `query_blocked` instead of listings. Transient DNS errors fail open.
- **Last-IP Protection**: With `prevent_pause_last_ip` enabled (default), hermEX refuses to pause the last active, unpaused egress IP in a pool. It records `pause_skipped_reason` and dispatches a critical alert instead.
- **Controlled Auto-Resume**: `auto_resume_on_delist` defaults to `false` (operator-approved resume). When enabled, only IPs whose `pause_reason` starts with `dnsbl:` are resumed automatically after delisting; manual pauses are untouched.
- **Horizontal Parity**: Pausing an IP calls `SetEgressIPPaused`, which every `mta` pod picks up dynamically via `LoadEgressRuntimeSnapshot` with no restart. In multi-pod clusters, the background worker acquires the `hermex_dnsbl_monitor` advisory lock so only one admin pod executes each scheduled sweep.

## Default Providers

Migration `0139_dnsbl_reputation_monitor.sql` seeds six enabled DNSBL providers:

| Zone                     | Name                 | IPv6 | Default Weight |
|--------------------------|----------------------|------|----------------|
| `zen.spamhaus.org`       | Spamhaus ZEN         | Yes  | `100`          |
| `bl.spamcop.net`         | SpamCop              | No   | `90`           |
| `b.barracudacentral.org` | Barracuda Reputation | No   | `90`           |
| `bl.mailspike.net`       | Mailspike            | No   | `80`           |
| `psbl.surriel.com`       | PSBL                 | No   | `70`           |
| `dnsbl.dronebl.org`      | DroneBL              | Yes  | `70`           |

## Configuration Surface

### Admin Panel & REST API

Open **Mail flow -> DNSBL reputation** (`/admin/ui/dnsbl-reputation`) to manage settings, providers, live reputation status, manual scans, and run history. The **Egress IP pools** page (`/admin/ui/egress-pools`) also displays each IP's latest DNSBL state and provides a per-IP **Check DNSBL** button.

REST endpoints:

- `GET / PUT /admin/dnsbl/settings` (`SystemAdmin`)
- `GET / POST /admin/dnsbl/providers`, `PUT / DELETE /admin/dnsbl/providers/{id}`
- `GET /admin/dnsbl/status`
- `POST /admin/dnsbl/sweep`
- `GET /admin/dnsbl/runs`, `GET /admin/dnsbl/runs/{id}`
- `POST /admin/egress-ips/{ipID}/check-dnsbl`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json show-dnsbl-settings
hermex-admin -config /etc/hermex/config.json set-dnsbl-settings --interval=15 --auto-pause=true --prevent-last-ip=true --auto-resume=false
hermex-admin -config /etc/hermex/config.json list-dnsbl-providers
hermex-admin -config /etc/hermex/config.json create-dnsbl-provider bl.example.test "Example RBL" --url=https://bl.example.test --weight=75
hermex-admin -config /etc/hermex/config.json run-dnsbl-sweep
hermex-admin -config /etc/hermex/config.json list-dnsbl-status
hermex-admin -config /etc/hermex/config.json list-dnsbl-runs --limit=20
hermex-admin -config /etc/hermex/config.json show-dnsbl-run 1
```

### MCP Tools

- `show_dnsbl_settings`, `set_dnsbl_settings`
- `list_dnsbl_providers`, `create_dnsbl_provider`, `update_dnsbl_provider`, `delete_dnsbl_provider`
- `list_dnsbl_status`, `run_dnsbl_sweep`, `check_egress_dnsbl`
- `list_dnsbl_runs`, `show_dnsbl_run`

## Alerts, Webhooks & Metrics

- **Direct Alert Targets**: State transitions (`listed`, `auto_paused`, `skipped_last_ip`, `delisted`) notify configured `alert_target_ids` (or all enabled targets when empty) and append rows to `alert_events`.
- **Webhook Events**: `egress.dnsbl.listed`, `egress.dnsbl.delisted`, `egress.dnsbl.auto_paused`, `egress.dnsbl.auto_resumed` (matched by `egress.*` and `egress.dnsbl.*`).
- **Prometheus Metrics**: `hermex_dnsbl_listed_ips`, `hermex_dnsbl_paused_ips`, `hermex_dnsbl_checks_total{trigger,outcome}`.
- **Alert Rule Metrics**: `dnsbl_listed_ips`, `dnsbl_paused_ips`.
