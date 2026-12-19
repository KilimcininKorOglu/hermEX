---
title: DMARC Forensic Reports (ruf), SPF Flattener & Policy Simulator
sidebar_label: DMARC ruf, SPF & Simulator
description: Inspect RFC 6591 forensic (ruf) failure reports with PII redaction, validate and flatten SPF records under the RFC 7208 10-lookup limit, and simulate DMARC policy transitions using real aggregate (rua) reports.
keywords: [DMARC, ruf, RFC 6591, SPF flattener, RFC 7208, DMARC simulator, RFC 7489, DNS]
---

# DMARC Forensic Reports (`ruf`), SPF Flattener & Policy Simulator

hermEX provides operator tooling for three related email authentication workflows:

- **DMARC Forensic (`ruf`) Report Inspection (RFC 6591 / RFC 5965)**: Filter, summarize, export (CSV/JSON), ingest, and delete forensic failure reports with default PII header redaction.
- **Per-Domain DMARC Policy Management (RFC 7489)**: Customize `p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`, `fo`, and default PII redaction per domain. Prescribed `_dmarc` TXT records automatically reflect these settings in the Admin Panel, CLI, and MCP.
- **DMARC Policy Transition Simulator (RFC 7489)**: Re-evaluate stored `rua` aggregate report records against candidate strict or relaxed alignment, subdomain override (`sp`), and rollout percentage (`pct`) values across `none`, `quarantine`, and `reject`.
- **SPF Lookup Validator & Flattener (RFC 7208)**: Recursively validate SPF mechanisms against the 10 DNS lookup limit and 2 void lookup limit, detect loops, multiple records, deprecated `ptr`, `+all`, and macros, generate size-safe `_spfN` TXT chunks, and monitor upstream IP drift in the background.

## Security & PII Redaction

Forensic `ruf` failure reports contain original message headers, which may include personal data or secrets.

- By default, sensitive headers (`Subject`, `To`, `Cc`, `BCC`, `Reply-To`, `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) are redacted when returned through the Admin UI, REST API, and MCP.
- Unredacted headers (`?raw=1`) are returned only to callers holding `SystemAdmin` or `ComplianceAdmin`. Domain administrators cannot bypass redaction.
- Per-domain redaction can be configured with `redact_ruf_pii` (enabled by default).
- Cross-domain failure report reads and deletes return `404 Not Found` so callers cannot probe report IDs in other domains.

## Admin Panel

- **Reports -> DMARC failure (`/admin/ui/reports?kind=failure`)**: Filter by domain, date range, `source_ip`, `auth_failure`, `dkim_domain`, or search text. View grouped failure summaries and download filtered CSV or JSON exports. Open any row to view `Identity-Alignment`, `User-Agent`, and headers (with a raw toggle for `SystemAdmin` and `ComplianceAdmin`).
- **DMARC & SPF Tools (`/admin/ui/dmarc-spf`)**:
  - Select a domain to edit its DMARC/`ruf` policy and preview the generated `_dmarc.<domain>` TXT record.
  - Run the policy transition simulator over real `rua` records to compare `none`, `quarantine`, and `reject` impacts and list risky senders with remediation hints.
  - Validate an SPF record, configure the SPF Flattener source record and refresh interval (minimum 300 seconds), inspect generated `_spfN` TXT chunks, and trigger a manual refresh/drift check.

## REST API

- `GET /admin/reports/failures` (supports `domain_id`, `from`, `to`, `source_ip`, `auth_failure`, `dkim_domain`, `q`, `raw=1`)
- `GET /admin/reports/failures/summary`
- `GET /admin/reports/failures/export?format=csv|json`
- `POST /admin/reports/failures/ingest` (`{"domain_id": 1, "raw_eml": "..."}`)
- `GET /admin/reports/failures/{id}` (`raw=1` honored only for `SystemAdmin` / `ComplianceAdmin`)
- `DELETE /admin/reports/failures/{id}`
- `GET /admin/domains/{id}/dmarc-policy` / `PUT /admin/domains/{id}/dmarc-policy`
- `POST /admin/domains/{id}/dmarc-simulate` (`{"adkim": "r|s", "aspf": "r|s", "pct": 0..100, "sp": "", "days": 30}`)
- `POST /admin/domains/{id}/spf-validate` (`{"record": "v=spf1 ..."}`)
- `GET /admin/domains/{id}/spf-flattener` / `PUT /admin/domains/{id}/spf-flattener`
- `POST /admin/domains/{id}/spf-flattener/refresh`

## CLI Parity (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json list-mail-reports --kind=failure --summary --source-ip=198.51.100.1
hermex-admin -config /etc/hermex/config.json show-domain-dmarc-policy example.com --json
hermex-admin -config /etc/hermex/config.json set-domain-dmarc-policy example.com --p=quarantine --sp=reject --pct=50 --ruf-enabled=on --ruf=mailto:ruf@example.com
hermex-admin -config /etc/hermex/config.json simulate-dmarc-policy example.com --adkim=s --aspf=r --days=30 --json
hermex-admin -config /etc/hermex/config.json validate-spf example.com --record="v=spf1 include:_spf.example.net -all" --json
hermex-admin -config /etc/hermex/config.json set-spf-flattener example.com --enabled=on --source="v=spf1 include:_spf.example.net -all" --interval=3600
hermex-admin -config /etc/hermex/config.json show-spf-flattener example.com --json
hermex-admin -config /etc/hermex/config.json refresh-spf-flattener example.com --json
hermex-admin -config /etc/hermex/config.json dns-records example.com
```

## MCP Parity

- **Read tools**: `list_dmarc_failures`, `summarize_dmarc_failures`, `show_domain_dmarc_policy`, `simulate_dmarc_policy`, `validate_spf`, `show_spf_flattener`
- **Write tools**: `set_domain_dmarc_policy`, `set_spf_flattener`, `refresh_spf_flattener`

## Background SPF Drift Monitoring

When the admin server runs, a background worker checks enabled SPF flattener profiles every 15 minutes under a distributed advisory lock (`hermex_spf_flattener`). When the SHA-256 hash of the flattened CIDR prefix list changes (`ip_hash`), hermEX:

1. Updates the stored flattened record and `_spfN` TXT chunks.
2. Marks `drift_detected=true` with `drift_detected_at`.
3. Emits a `directory.spf.drift` webhook event and records an `spf.flattener_drift` audit event.
